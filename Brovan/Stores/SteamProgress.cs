using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace Brovan.Stores
{
    internal enum SteamStep
    {
        Starting,
        Updating,
        Installing,
        SigningIn,
        Checking,
        Preparing,
        Launching,
        Running,
        Saving,
        Finished,
    }

    internal enum SteamNotice
    {
        None,
        Offline,
        SignIn,
        Saves,
        Question,
        Refused,
        Slow,
    }

    internal enum SteamCloud
    {
        None,
        Saving,
        Saved,
        Failed,
    }

    // Again: the game starts in a Steam that is signed in already. Sync: Steam starts only to finish an earlier save.
    internal enum SteamPurpose
    {
        Play,
        Again,
        Sync,
    }

    internal readonly record struct SteamMarks(long Bootstrap, long Connection, long Console, long Process, long Cloud);

    internal sealed record SteamLogs(IEnumerable<string> Bootstrap, IEnumerable<string> Connection, IEnumerable<string> Console,
        IEnumerable<string> Process, IEnumerable<string> Cloud);

    // Stamp changes with every line that says something new. AgainMs is when to ask again if no log changes, 0 for never.
    internal sealed record SteamAnswer(SteamStep Step, SteamNotice Notice, SteamCloud Cloud, bool Close, int? ExitCode, long DoneKb, long TotalKb,
        int Stamp, int AgainMs, bool First = false);

    // Steam documents none of these lines. A line that is missing leaves the answer at the last step that was logged.
    internal static class SteamProgress
    {
        private const string LogFolder = "logs";
        private const int QuestionMs = 5_000;
        private const int SignInMs = 10_000;

        // A Steam that remembers the player begins to sign in about 20 seconds after its start.
        private const int SyncSignInMs = 90_000;
        private const int SlowMs = 60_000;
        private const int PreparingMs = 2_000;
        // Steam writes nothing while it unpacks and while setups run.
        private const int SlowInstallMs = 600_000;
        // Steam begins to send a save some seconds after the game has ended.
        private const int CloudBeginsMs = 30_000;
        private const int NoCloudMs = 5_000;
        private const int CloudQuietMs = 120_000;
        private const int NothingToSendMs = 3_000;
        private const int ConnectFailures = 3;
        private const long MaxLogBytes = 8 << 20;
        private const int StampLength = 21;

        private static readonly string[] Files = { "bootstrap_log", "connection_log", "console_log", "gameprocess_log", "cloud_log" };

        // Steam's answers to a sign-in that another try can change.
        private static readonly string[] Passing = { "OK", "No Connection", "Service Unavailable", "Try Another CM", "Timeout", "Busy", "Rate Limit Exceeded" };

        public static SteamMarks Mark(string steam) => new(Length(steam, 0), Length(steam, 1), Length(steam, 2), Length(steam, 3), Length(steam, 4));

        // sameMs is how long the stamp of the last answer, lastStamp, has not changed. Null when nothing can change any more.
        public static SteamAnswer Read(string steam, uint app, SteamMarks marks, long sameMs, SteamPurpose purpose = SteamPurpose.Play, int? lastStamp = null)
        {
            SteamAnswer At(long same) => Read(app, new SteamLogs(Lines(steam, 0, marks.Bootstrap), Lines(steam, 1, marks.Connection),
                Lines(steam, 2, marks.Console), Lines(steam, 3, marks.Process), Lines(steam, 4, marks.Cloud)), same, purpose);
            SteamAnswer answer = At(sameMs);
            return lastStamp is { } last && last != answer.Stamp ? At(0) : answer;
        }

        internal static SteamAnswer Read(uint app, SteamLogs logs, long sameMs, SteamPurpose purpose = SteamPurpose.Play)
        {
            int stamp = 0;
            string id = app.ToString(CultureInfo.InvariantCulture);

            long done = 0;
            long total = 0;
            bool updateFailed = false;
            bool installing = false;
            bool first = false;
            foreach (string line in logs.Bootstrap)
            {
                if (line.Contains("] Startup - Steam Client launched", StringComparison.Ordinal))
                {
                    (done, total, updateFailed, installing) = (0, 0, false, false);
                    stamp++;
                }
                else if (line.Contains("] Downloaded new manifest", StringComparison.Ordinal))
                {
                    first = line.Contains(" installed version 0,", StringComparison.Ordinal);
                }
                else if (line.Contains("] Extracting package", StringComparison.Ordinal) || line.Contains("] Installing update", StringComparison.Ordinal))
                {
                    installing = true;
                    stamp++;
                }
                else if (line.Contains("] Update complete", StringComparison.Ordinal))
                {
                    (done, total, installing) = (0, 0, false);
                    stamp++;
                }
                else if (TryReadDownload(line, out long have, out long all))
                {
                    (done, total) = (have, all);
                    stamp++;
                }
                else if (line.Contains("] Error: ", StringComparison.Ordinal))
                {
                    updateFailed = true;
                    stamp++;
                }
            }

            bool up = false;
            bool tried = false;
            bool refused = false;
            bool signedIn = purpose == SteamPurpose.Again;
            bool noNetwork = false;
            int failures = 0;
            foreach (string line in logs.Connection)
            {
                if (line.Contains("] Client version:", StringComparison.Ordinal))
                {
                    (up, tried, refused, signedIn, noNetwork, failures) = (true, false, false, false, false, 0);
                    stamp++;
                }
                else if (line.Contains(" [Logged On, ", StringComparison.Ordinal))
                {
                    if (!signedIn)
                        stamp++;
                    (signedIn, refused, noNetwork, failures) = (true, false, false, 0);
                }
                else if (line.Contains("RecvMsgClientLogOnResponse()", StringComparison.Ordinal))
                {
                    // Steam answers a connection that waits for the player about once a minute.
                    if (line.Contains(" ignored since ", StringComparison.Ordinal))
                        continue;
                    refused = !Array.Exists(Passing, result => line.Contains("'" + result + "'", StringComparison.OrdinalIgnoreCase));
                    stamp++;
                }
                else if (line.Contains(" Logging on [", StringComparison.Ordinal) || line.Contains(" LogOn() called", StringComparison.Ordinal))
                {
                    tried = true;
                }
                else if (line.Contains(" ConnectFailed()", StringComparison.Ordinal))
                {
                    failures++;
                }
                else if (line.Contains(" Connectivity test: result=", StringComparison.Ordinal))
                {
                    noNetwork = line.Contains("result=NoLAN", StringComparison.Ordinal);
                }
            }

            string action = null;
            string task = null;
            bool waiting = false;
            bool stopped = false;
            foreach (string line in logs.Console)
            {
                int at = line.IndexOf("GameAction [AppID " + id + ",", StringComparison.Ordinal);
                if (at < 0)
                    continue;
                stamp++;
                string number = line[at..].Split(']')[0];
                if (number != action)
                    (action, task, waiting, stopped) = (number, null, false, false);
                if (After(line, "LaunchApp changed task to ") is { } next)
                    (task, waiting) = (next.Split(' ')[0], false);
                else if (line.Contains("LaunchApp waiting for user response", StringComparison.Ordinal))
                    waiting = true;
                else if (line.Contains("LaunchApp continues", StringComparison.Ordinal))
                    waiting = false;
                else if (line.Contains("LaunchApp failed", StringComparison.Ordinal))
                    stopped = true;
            }

            bool running = false;
            string ended = null;
            int? exitCode = null;
            foreach (string line in logs.Process)
            {
                if (line.Contains("] AppID " + id + " adding PID ", StringComparison.Ordinal))
                {
                    (running, ended, exitCode) = (true, null, null);
                    stamp++;
                }
                else if (line.Contains("] AppID " + id + " no longer tracking PID ", StringComparison.Ordinal))
                {
                    if (int.TryParse(After(line, "exit code "), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int code))
                        exitCode = code;
                }
                else if (line.Contains("] Remove " + id + " from running list", StringComparison.Ordinal))
                {
                    (running, ended) = (false, Time(line));
                    stamp++;
                }
            }

            if (ended != null)
                return Saving(id, ended, logs.Cloud, exitCode, sameMs, stamp);
            if (purpose == SteamPurpose.Sync && signedIn)
                return Syncing(id, logs.Cloud, sameMs, stamp);

            SteamStep step = running ? SteamStep.Running
                : task is "CreatingProcess" or "WaitingGameWindow" or "Completed" ? SteamStep.Launching
                : task != null || signedIn ? SteamStep.Checking
                : up ? SteamStep.SigningIn
                : installing ? SteamStep.Installing
                : total > 0 ? SteamStep.Updating
                : SteamStep.Starting;
            SteamNotice notice = SteamNotice.None;
            long until = 0;
            bool Reached(long ms)
            {
                if (sameMs >= ms)
                    return true;
                until = until == 0 ? ms : Math.Min(until, ms);
                return false;
            }

            // Steam passes this task in every start, and stays in it while the setups of the game run.
            if (step == SteamStep.Checking && task == "RunningInstallScript" && Reached(PreparingMs))
                step = SteamStep.Preparing;

            if (step != SteamStep.Running)
            {
                bool offline = step is SteamStep.Starting or SteamStep.Updating or SteamStep.Installing ? updateFailed
                    : step == SteamStep.SigningIn && (noNetwork || failures >= ConnectFailures);
                if (offline)
                    notice = SteamNotice.Offline;
                else if (stopped)
                    notice = SteamNotice.Refused;
                else if (waiting && Reached(QuestionMs))
                    notice = task == "SynchronizingCloud" ? SteamNotice.Saves : SteamNotice.Question;
                else if (step == SteamStep.SigningIn && (refused || (!tried && Reached(purpose == SteamPurpose.Sync ? SyncSignInMs : SignInMs))))
                    notice = SteamNotice.SignIn;
                else if (Reached(step is SteamStep.Preparing or SteamStep.Installing ? SlowInstallMs : SlowMs))
                    notice = SteamNotice.Slow;
            }
            return new SteamAnswer(step, notice, SteamCloud.None, false, null, done, total, stamp, until == 0 ? 0 : (int)(until - sameMs), first);
        }

        // Steam compares its saves with the cloud after every sign-in and sends what is newer here.
        private static SteamAnswer Syncing(string id, IEnumerable<string> cloud, long sameMs, int stamp)
        {
            bool compared = false;
            bool uploading = false;
            bool? saved = null;
            foreach (string line in cloud)
            {
                if (!line.Contains("[AppID " + id + "]", StringComparison.Ordinal))
                    continue;
                stamp++;
                if (line.Contains(" Eval complete", StringComparison.Ordinal))
                    compared = true;
                else if (Sends(line))
                    uploading = true;
                else if (After(line, " Upload complete, result ") is { } result)
                    saved = result.StartsWith("OK", StringComparison.Ordinal);
            }

            SteamAnswer Answer(SteamStep step, SteamCloud state, int again) =>
                new(step, SteamNotice.None, state, step == SteamStep.Finished, null, 0, 0, stamp, again);

            if (saved is { } known)
                return Answer(SteamStep.Finished, known ? SteamCloud.Saved : SteamCloud.Failed, 0);
            if (compared && !uploading && sameMs >= NothingToSendMs)
                return Answer(SteamStep.Finished, SteamCloud.Saved, 0);
            int limit = compared && !uploading ? NothingToSendMs : CloudQuietMs;
            return sameMs < limit ? Answer(SteamStep.Saving, SteamCloud.Saving, (int)(limit - sameMs)) : Answer(SteamStep.Finished, SteamCloud.Failed, 0);
        }

        private static bool Sends(string line) => line.Contains(" Need to upload file ", StringComparison.Ordinal)
            || line.Contains(" Need to forget file ", StringComparison.Ordinal) || line.Contains(" Upload batch initiated", StringComparison.Ordinal);

        private static SteamAnswer Saving(string id, string ended, IEnumerable<string> cloud, int? exitCode, long sameMs, int stamp)
        {
            bool hasCloud = false;
            bool syncing = false;
            bool compared = false;
            bool uploading = false;
            bool? saved = null;
            foreach (string line in cloud)
            {
                if (!line.Contains("[AppID " + id + "]", StringComparison.Ordinal))
                    continue;
                hasCloud |= line.Contains(" Starting sync (AC Launch", StringComparison.Ordinal);
                if (string.CompareOrdinal(Time(line), ended) < 0)
                    continue;
                stamp++;
                if (line.Contains(" Starting sync (up", StringComparison.Ordinal))
                    (syncing, compared, uploading, saved) = (true, false, false, null);
                else if (line.Contains(" Currently already synced to global change number ", StringComparison.Ordinal))
                    compared = true;
                else if (Sends(line))
                    uploading = true;
                else if (After(line, " Upload complete, result ") is { } result)
                    saved = result.StartsWith("OK", StringComparison.Ordinal);
            }

            SteamAnswer Wait(SteamCloud state, int limit) =>
                new(SteamStep.Saving, SteamNotice.None, state, false, exitCode, 0, 0, stamp, (int)(limit - sameMs));
            SteamAnswer Done(SteamCloud state) => new(SteamStep.Finished, SteamNotice.None, state, true, exitCode, 0, 0, stamp, 0);

            if (syncing && saved is { } known)
                return Done(known ? SteamCloud.Saved : SteamCloud.Failed);
            if (!syncing && !hasCloud)
                return sameMs < NoCloudMs ? Wait(SteamCloud.None, NoCloudMs) : Done(SteamCloud.None);
            if (!syncing)
                return sameMs < CloudBeginsMs ? Wait(SteamCloud.Saving, CloudBeginsMs) : Done(SteamCloud.Failed);

            // Steam writes no line that says there was nothing to send.
            if (compared && !uploading)
                return sameMs < NothingToSendMs ? Wait(SteamCloud.Saving, NothingToSendMs) : Done(SteamCloud.Saved);
            return sameMs < CloudQuietMs ? Wait(SteamCloud.Saving, CloudQuietMs) : Done(SteamCloud.Failed);
        }

        private static bool TryReadDownload(string line, out long done, out long total)
        {
            done = 0;
            total = 0;
            if (After(line, "Downloading update (") is not { } text)
                return false;
            string[] words = text.Split(' ');
            return words.Length >= 3 && words[1] == "of" && TryReadCount(words[0], out done) && TryReadCount(words[2], out total) && total > 0;
        }

        // Steam groups the digits with commas.
        private static bool TryReadCount(string text, out long value) =>
            long.TryParse(text.Replace(",", ""), NumberStyles.None, CultureInfo.InvariantCulture, out value);

        private static string After(string line, string words)
        {
            int at = line.IndexOf(words, StringComparison.Ordinal);
            return at < 0 ? null : line[(at + words.Length)..];
        }

        private static string Time(string line) => line.Length >= StampLength && line[0] == '[' ? line[..StampLength] : "";

        private static string PathOf(string steam, int log, bool previous) =>
            Path.Combine(steam, LogFolder, Files[log] + (previous ? ".previous.txt" : ".txt"));

        private static long Length(string steam, int log)
        {
            FileInfo file = new(PathOf(steam, log, false));
            return file.Exists ? file.Length : 0;
        }

        // Steam moves a full log to a file named "previous" and starts an empty one.
        private static IEnumerable<string> Lines(string steam, int log, long from)
        {
            long length = Length(steam, log);
            if (length < from)
            {
                foreach (string line in FileLines(PathOf(steam, log, true), from))
                    yield return line;
                from = 0;
            }
            foreach (string line in FileLines(PathOf(steam, log, false), from))
                yield return line;
        }

        private static IEnumerable<string> FileLines(string path, long from)
        {
            if (!File.Exists(path))
                yield break;
            using FileStream file = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            file.Position = Math.Max(Math.Min(from, file.Length), file.Length - MaxLogBytes);
            using StreamReader reader = new(file, Encoding.UTF8);
            while (reader.ReadLine() is { } line)
                yield return line;
        }
    }
}
