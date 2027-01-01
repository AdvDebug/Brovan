using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using Brovan.Core.Helpers;
using static Brovan.Stores.StoreJson;

namespace Brovan.Stores
{
    internal enum QueueState
    {
        Queued,
        Running,
        Paused,
        Failed,
        Canceled,
        Staged,
        Finishing,
        Done,
    }

    internal sealed class QueueEntry
    {
        public string Id = "";
        public string Store = "";
        public string App = "";
        public string Namespace = "";
        public string Item = "";
        public string Title = "";
        public string Cover = "";
        public string Root = "";
        public InstallKind Kind;
        public QueueState State;
        public bool InPlace;
        public bool SwitchAsked;
        public bool Incomplete;
        public long Bytes;
        public long Applied;
        public long Total;
        public long Downloaded;
        public long FinishedAt;
        public string Error = "";
        public string Message = "";
        public JsonObject Installed;
        public long RetryAt;
        public int Failures;

        public string Operation => Id + ":" + Name(Kind);

        public string Key => Store + ":" + App + "#" + Id;

        public bool ChangesInPlace => Kind == InstallKind.Repair || InPlace;

        public JsonObject Game() => new() { ["namespace"] = Namespace, ["item"] = Item, ["app"] = App, ["title"] = Title };

        public JsonObject ToJson() => new()
        {
            ["id"] = Id,
            ["store"] = Store,
            ["app"] = App,
            ["namespace"] = Namespace,
            ["item"] = Item,
            ["title"] = Title,
            ["cover"] = Cover,
            ["root"] = Root,
            ["kind"] = Name(Kind),
            ["state"] = Name(State),
            ["inPlace"] = InPlace,
            ["switchAsked"] = SwitchAsked,
            ["incomplete"] = Incomplete,
            ["bytes"] = Bytes,
            ["applied"] = Applied,
            ["total"] = Total,
            ["downloaded"] = Downloaded,
            ["finishedAt"] = FinishedAt,
            ["error"] = Error,
            ["message"] = Message,
            ["installed"] = Installed?.DeepClone(),
        };

        public static QueueEntry Read(JsonElement json)
        {
            string id = Text(json, "id"), store = Text(json, "store"), app = Text(json, "app"), root = Text(json, "root");
            if (string.IsNullOrEmpty(id) || string.IsNullOrEmpty(store) || string.IsNullOrEmpty(app)
                || string.IsNullOrEmpty(root) || !Path.IsPathFullyQualified(root))
                return null;

            return new QueueEntry
            {
                Id = id,
                Store = store,
                App = app,
                Namespace = Text(json, "namespace") ?? "",
                Item = Text(json, "item") ?? "",
                Title = Text(json, "title") ?? app,
                Cover = Text(json, "cover") ?? "",
                Root = root,
                Kind = Value<InstallKind>(json, "kind"),
                State = Value<QueueState>(json, "state"),
                InPlace = Flag(json, "inPlace"),
                SwitchAsked = Flag(json, "switchAsked"),
                Incomplete = Flag(json, "incomplete"),
                Bytes = Number(json, "bytes"),
                Applied = Number(json, "applied"),
                Total = Number(json, "total"),
                FinishedAt = Number(json, "finishedAt"),
                Error = Text(json, "error") ?? "",
                Message = Text(json, "message") ?? "",
                Installed = json.TryGetProperty("installed", out JsonElement installed) && installed.ValueKind == JsonValueKind.Object
                    ? JsonObject.Create(installed.Clone()) : null,
            };
        }

        private static T Value<T>(JsonElement json, string name) where T : struct, Enum =>
            Enum.TryParse(Text(json, name), true, out T value) && Enum.IsDefined(value) ? value : default;

        private static bool Flag(JsonElement json, string name) =>
            json.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.True;

        internal static long Number(JsonElement json, string name) =>
            json.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out long number)
                ? number : 0;
    }

    // Lock order: the queue's gate is never held across a store call.
    internal sealed class StoreQueue
    {
        private const string ListFile = "downloads.json";
        private const string LockFile = "downloads.lock";
        private const long MaxListBytes = 16 << 20;
        private const int MaxFinished = 20;
        private const int MaxRemoveAttempts = 5;
        private const int OpenWaitMs = 15_000;
        private const int OpenRetryMs = 200;
        private const int BusyRetryMs = 5_000;
        private const int FirstRetryMs = 15_000;
        private const int LastRetryMs = 10 * 60_000;
        private const int ProgressMs = 500;
        private const int IdleAnswerMs = 25_000;

        private static readonly object OpenGate = new();
        private static StoreQueue _current;

        private readonly object _gate = new();
        private readonly string _directory;
        private readonly Func<string, string, JsonObject, JsonObject> _call;
        private readonly Func<int, bool> _waitForDownload;
        private readonly List<QueueEntry> _entries = new();
        private readonly Thread _runner;
        private QueueEntry _downloading;
        private FileStream _lock;
        private bool _opened;
        private bool _stopping;
        private long _version = 1;

        internal StoreQueue(string directory, Func<string, string, JsonObject, JsonObject> call, Func<int, bool> waitForDownload)
        {
            _directory = directory;
            _call = call;
            _waitForDownload = waitForDownload;
            _runner = new Thread(Run) { IsBackground = true, Name = "store queue" };
            _runner.Start();
        }

        // Requests run side by side, so one can come here before the one that opens the list.
        public static StoreQueue Current
        {
            get
            {
                long until = Environment.TickCount64 + OpenWaitMs;
                lock (OpenGate)
                {
                    while (_current == null && until - Environment.TickCount64 is > 0 and long left)
                        Monitor.Wait(OpenGate, (int)left);
                    return _current ?? throw new StoreException(StoreFailure.Failed, "The download list is not open.");
                }
            }
        }

        public static void Open(string directory, Func<string, string, JsonObject, JsonObject> call)
        {
            lock (OpenGate)
            {
                _current ??= new StoreQueue(directory, call, StoreDownloads.Wait);
                Monitor.PulseAll(OpenGate);
            }
        }

        public static void StopCurrent()
        {
            lock (OpenGate)
                _current?.Stop();
        }

        public static void JoinCurrent(int milliseconds)
        {
            StoreQueue current;
            lock (OpenGate)
                current = _current;
            current?.Join(milliseconds);
        }

        public void Stop()
        {
            lock (_gate)
            {
                _stopping = true;
                Monitor.PulseAll(_gate);
            }
        }

        public bool Join(int milliseconds) => _runner.Join(milliseconds);

        public string Execute(string op, JsonElement request)
        {
            string id = Text(request, "id");
            JsonObject reply = new() { ["ok"] = true };
            switch (op)
            {
                case "queueList":
                    List(QueueEntry.Number(request, "seen"), reply);
                    break;
                case "queueAdd":
                    reply["id"] = Add(request);
                    break;
                case "queuePause":
                    Change(id, entry => entry.State is QueueState.Queued or QueueState.Running, entry => entry.State = QueueState.Paused);
                    break;
                case "queueResume":
                    Change(id, entry => entry.State is QueueState.Paused or QueueState.Failed || entry.State == QueueState.Staged && !entry.SwitchAsked, entry =>
                    {
                        if (entry.State == QueueState.Staged)
                            AskSwitch(entry);
                        else
                            Requeue(entry);
                    });
                    break;
                case "queueFirst":
                    First(id);
                    break;
                case "queueCancel":
                    Change(id, entry => entry.State is not (QueueState.Finishing or QueueState.Done or QueueState.Canceled), entry =>
                    {
                        entry.State = QueueState.Canceled;
                        entry.RetryAt = 0;
                        entry.Failures = 0;
                    });
                    break;
                case "queueSwitch":
                    Change(id, entry => entry.State == QueueState.Staged && !entry.SwitchAsked, AskSwitch);
                    break;
                case "queueConfirm":
                    Change(id, entry => entry.State == QueueState.Finishing, entry =>
                    {
                        entry.State = QueueState.Done;
                        entry.FinishedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                        TrimFinished();
                    });
                    break;
                case "queueClear":
                    Change(id, entry => entry.State == QueueState.Done, entry => _entries.Remove(entry));
                    break;
                case "queueClose":
                    Stop();
                    StopDownload(null);
                    reply["stopped"] = Join(OpenWaitMs);
                    break;
                default:
                    throw new StoreException(StoreFailure.Failed, "Unknown store request.");
            }
            return reply.ToJsonString();
        }

        private void List(long seen, JsonObject reply)
        {
            WaitForOpen();
            bool downloading;
            lock (_gate)
            {
                downloading = _entries.Exists(entry => entry.State == QueueState.Running);
                long until = Environment.TickCount64 + (downloading ? ProgressMs : IdleAnswerMs);
                while (_version == seen && !_stopping && until - Environment.TickCount64 is > 0 and long left)
                    Monitor.Wait(_gate, (int)left);

                downloading = _entries.Exists(entry => entry.State == QueueState.Running);
            }

            JsonObject status = downloading ? _call(null, "installStatus", new JsonObject()) : null;
            JsonArray entries = new();
            lock (_gate)
            {
                if (_entries.Find(entry => entry.State == QueueState.Running) is { } running && StoreReply(status, "key") == running.Key)
                    ReadProgress(running, status);
                foreach (QueueEntry entry in _entries)
                    entries.Add((JsonNode)entry.ToJson());
                reply["version"] = _version;
            }
            reply["entries"] = entries;
        }

        private static void ReadProgress(QueueEntry entry, JsonObject status)
        {
            entry.Applied = StoreNumber(status, "applied");
            entry.Total = StoreNumber(status, "total");
            entry.Downloaded = StoreNumber(status, "downloaded");
        }

        private string Add(JsonElement request)
        {
            WaitForOpen();
            QueueEntry added = QueueEntry.Read(Named(request)) ?? throw new StoreException(StoreFailure.Failed, "The game in the request is incomplete.");
            added.State = QueueState.Queued;
            added.SwitchAsked = added.Incomplete = false;
            lock (_gate)
            {
                QueueEntry previous = _entries.Find(entry => entry.Store == added.Store && entry.App == added.App && entry.State != QueueState.Canceled);
                if (previous is { State: QueueState.Queued or QueueState.Running })
                    return previous.Id;
                if (previous is { State: QueueState.Staged or QueueState.Finishing })
                    throw new StoreException(StoreFailure.Failed, "The last download of this game is not finished yet.");
                if (previous is { State: QueueState.Paused or QueueState.Failed })
                {
                    if (previous.Kind != added.Kind)
                        throw new StoreException(StoreFailure.Failed, "Finish or cancel the last download of this game first.");
                    Requeue(previous);
                    Changed();
                    return previous.Id;
                }
                if (_entries.Exists(entry => entry != previous && entry.State != QueueState.Done
                    && string.Equals(Path.TrimEndingDirectorySeparator(entry.Root), Path.TrimEndingDirectorySeparator(added.Root), StringComparison.OrdinalIgnoreCase)))
                    throw new StoreException(StoreFailure.Failed, "Another download uses that folder.");

                if (previous != null)
                    _entries.Remove(previous);
                _entries.Add(added);
                if (Changed())
                    return added.Id;

                _entries.Remove(added);
                throw new StoreException(StoreFailure.Failed, "The download list could not be saved.");
            }
        }

        private static JsonElement Named(JsonElement request)
        {
            JsonObject entry = request.TryGetProperty("entry", out JsonElement asked) && asked.ValueKind == JsonValueKind.Object
                ? JsonObject.Create(asked.Clone()) : throw new StoreException(StoreFailure.Failed, "No game in the request.");
            entry["id"] = Guid.NewGuid().ToString("N");
            using JsonDocument document = JsonDocument.Parse(entry.ToJsonString());
            return document.RootElement.Clone();
        }

        private void First(string id)
        {
            string stop = null;
            Change(id, entry => entry.State is QueueState.Queued or QueueState.Paused or QueueState.Failed, entry =>
            {
                Requeue(entry);
                _entries.Remove(entry);
                _entries.Insert(0, entry);
                if (_entries.Find(other => other.State == QueueState.Running) is { } running)
                {
                    running.State = QueueState.Queued;
                    stop = running.Key;
                }
            });
            if (stop != null)
                StopDownload(stop);
        }

        private static void AskSwitch(QueueEntry entry)
        {
            entry.SwitchAsked = true;
            entry.Message = "";
            entry.RetryAt = 0;
        }

        private static void Requeue(QueueEntry entry)
        {
            entry.State = QueueState.Queued;
            entry.Error = "";
            entry.Message = "";
            entry.RetryAt = 0;
            entry.Failures = 0;
        }

        private void Change(string id, Predicate<QueueEntry> allowed, Action<QueueEntry> change)
        {
            WaitForOpen();
            string stop = null;
            lock (_gate)
            {
                QueueEntry entry = _entries.Find(entry => entry.Id == id);
                if (entry == null || !allowed(entry))
                    return;
                if (entry.State == QueueState.Running)
                    stop = entry.Key;
                change(entry);
                Changed();
            }
            if (stop != null)
                StopDownload(stop);
        }

        private void StopDownload(string key) => _call(null, "installStop", new JsonObject { ["key"] = key });

        private void WaitForOpen()
        {
            long until = Environment.TickCount64 + OpenWaitMs;
            lock (_gate)
            {
                while (!_opened && !_stopping && until - Environment.TickCount64 is > 0 and long left)
                    Monitor.Wait(_gate, (int)left);
                if (!_opened)
                    throw new StoreException(StoreFailure.Failed, "Another Brovan is still closing its downloads. Try again in a moment.");
            }
        }

        // Called with the gate held.
        private bool Changed()
        {
            _version++;
            Monitor.PulseAll(_gate);
            try
            {
                return WriteAtomic(Path.Combine(_directory, ListFile), MaxListBytes, writer =>
                {
                    JsonArray entries = new();
                    foreach (QueueEntry entry in _entries)
                        entries.Add((JsonNode)entry.ToJson());
                    new JsonObject { ["entries"] = entries }.WriteTo(writer);
                });
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                Utils.LogError("[stores] The download list was not saved: " + failure.Message);
                return false;
            }
        }

        // Called with the gate held.
        private void TrimFinished()
        {
            foreach (QueueEntry old in _entries.Where(entry => entry.State == QueueState.Done)
                .OrderByDescending(entry => entry.FinishedAt).Skip(MaxFinished).ToArray())
                _entries.Remove(old);
        }

        private void Run()
        {
            try
            {
                if (!TakeLock())
                    return;
                if (!Load())
                    return;
                Recover();
                lock (_gate)
                {
                    _opened = true;
                    Changed();
                }
                // A cancel and the end of an update do not wait for the download of another game.
                Thread folders = new(() => Work(false)) { IsBackground = true, Name = "store folders" };
                folders.Start();
                Work(true);
                folders.Join();
            }
            catch (Exception failure)
            {
                Utils.LogError("[stores] The download list stopped: " + failure);
                Stop();
            }
            finally
            {
                _lock?.Dispose();
            }
        }

        private void Work(bool downloads)
        {
            while (Next(downloads) is { } entry)
            {
                try
                {
                    Step(entry);
                }
                catch (Exception failure)
                {
                    Utils.LogError("[stores] A download step failed: " + failure);
                    lock (_gate)
                    {
                        if (entry.State == QueueState.Canceled && entry.Failures++ < MaxRemoveAttempts)
                            Later(entry, QueueState.Canceled, BusyRetryMs, "", "");
                        else
                            Fail(entry, entry.State, "", failure.GetType().Name);
                    }
                }
                finally
                {
                    lock (_gate)
                    {
                        if (downloads)
                            _downloading = null;
                        Monitor.PulseAll(_gate);
                    }
                }
            }
        }

        // The Brovan that the launcher used before can still answer its last calls.
        private bool TakeLock()
        {
            lock (_gate)
            {
                while (!_stopping)
                {
                    try
                    {
                        Directory.CreateDirectory(_directory);
                        _lock = new FileStream(Path.Combine(_directory, LockFile), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                        return true;
                    }
                    catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
                    {
                        Monitor.Wait(_gate, OpenRetryMs);
                    }
                }
                return false;
            }
        }

        private bool Load()
        {
            string path = Path.Combine(_directory, ListFile);
            if (ReadList(path) is not { } list)
                return false;
            if (list.Length == 0)
                return true;

            try
            {
                using JsonDocument document = JsonDocument.Parse(list);
                foreach (JsonElement json in document.RootElement.GetProperty("entries").EnumerateArray())
                {
                    if (json.ValueKind == JsonValueKind.Object && QueueEntry.Read(json) is { } entry)
                        _entries.Add(entry);
                }
            }
            catch (Exception failure) when (failure is JsonException or InvalidOperationException or KeyNotFoundException)
            {
                Utils.LogError("[stores] The download list is damaged, a copy is kept: " + failure.Message);
                _entries.Clear();
                File.Move(path, path + ".broken", true);
            }
            return true;
        }

        // Another program can hold the file for a moment, and the next save would replace a list that was not read. Null at a stop.
        private byte[] ReadList(string path)
        {
            lock (_gate)
            {
                while (!_stopping)
                {
                    try
                    {
                        return File.ReadAllBytes(path);
                    }
                    catch (Exception failure) when (failure is FileNotFoundException or DirectoryNotFoundException)
                    {
                        return Array.Empty<byte>();
                    }
                    catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
                    {
                        Monitor.Wait(_gate, OpenRetryMs);
                    }
                }
                return null;
            }
        }

        // The folder knows better than the list when the last run was cut off.
        private void Recover()
        {
            foreach (QueueEntry entry in _entries)
            {
                if (entry.State == QueueState.Done)
                    continue;
                if (entry.State == QueueState.Running)
                    entry.State = QueueState.Queued;

                JsonObject folder = Folder(entry, out _);
                bool ours = StoreReply(folder, "operation") == entry.Operation;
                if (ours && StoreReply(folder, "state") == "published")
                    Publish(entry, folder);
                else if (ours && StoreReply(folder, "state") == "staged" && entry.State != QueueState.Canceled)
                    entry.State = QueueState.Staged;
                else if (entry.State == QueueState.Finishing && folder != null
                    || entry.State == QueueState.Staged && ours && StoreReply(folder, "state") == "downloading")
                    Requeue(entry);
            }
        }

        private QueueEntry Next(bool downloads)
        {
            lock (_gate)
            {
                while (!_stopping)
                {
                    long now = Environment.TickCount64, soonest = long.MaxValue;
                    QueueEntry next = null;
                    foreach (QueueEntry entry in _entries)
                    {
                        bool wanted = downloads ? entry.State == QueueState.Queued
                            : entry != _downloading && (entry.State == QueueState.Canceled || entry.State == QueueState.Staged && entry.SwitchAsked);
                        if (!wanted)
                            continue;
                        if (entry.RetryAt > now)
                            soonest = Math.Min(soonest, entry.RetryAt);
                        else
                            next ??= entry;
                    }
                    if (next != null)
                    {
                        if (downloads)
                            _downloading = next;
                        return next;
                    }
                    Monitor.Wait(_gate, soonest == long.MaxValue ? Timeout.Infinite : (int)Math.Min(soonest - now, int.MaxValue));
                }
                return null;
            }
        }

        private void Step(QueueEntry entry)
        {
            QueueState state;
            lock (_gate)
                state = entry.State;

            JsonObject folder = Folder(entry, out string problem);
            if (folder == null)
            {
                if (problem == null)
                    Later(entry, state, BusyRetryMs, "", "The folder of this game is in use.");
                else
                    Fail(entry, state, "", problem);
                return;
            }
            switch (state)
            {
                case QueueState.Canceled:
                    Discard(entry, folder);
                    break;
                case QueueState.Staged:
                    Switch(entry);
                    break;
                case QueueState.Queued:
                    if (entry.Kind == InstallKind.Install && Taken(entry, folder) is { } taken)
                        Fail(entry, state, "", taken);
                    else
                        Install(entry);
                    break;
            }
        }

        // A cancel deletes the folder of an install, so nothing else may be in it.
        private static string Taken(QueueEntry entry, JsonObject folder)
        {
            if (StoreReply(folder, "operation") == entry.Operation)
                return null;
            if (StoreReply(folder, "state") != "none")
                return "Another game is installed in " + entry.Root + ".";
            return Directory.Exists(entry.Root) && Directory.EnumerateFileSystemEntries(entry.Root)
                .Any(path => Path.GetFileName(path) != StoreInstaller.StateDirectory)
                ? "There are other files in " + entry.Root + "." : null;
        }

        private void Install(QueueEntry entry)
        {
            if (!Advance(entry, QueueState.Queued, QueueState.Running))
                return;

            JsonObject reply = _call(entry.Store, "install", new JsonObject
            {
                ["game"] = entry.Game(),
                ["request"] = entry.Id,
                ["root"] = entry.Root,
                ["kind"] = Name(entry.Kind),
                ["allowInPlace"] = entry.ChangesInPlace,
            });
            if (!Ok(reply))
            {
                Settle(entry, StoreReply(reply, "error"), StoreReply(reply, "message"));
                return;
            }

            // A pause that came before the download began has stopped nothing.
            bool wanted;
            lock (_gate)
                wanted = entry.State == QueueState.Running && !_stopping;
            if (!wanted)
                StopDownload(entry.Key);
            _waitForDownload(Timeout.Infinite);

            JsonObject status = _call(null, "installStatus", new JsonObject());
            if (StoreReply(status, "key") != entry.Key)
            {
                Advance(entry, QueueState.Running, QueueState.Queued);
                return;
            }
            lock (_gate)
                ReadProgress(entry, status);
            switch (StoreReply(status, "state"))
            {
                case "done":
                    lock (_gate)
                    {
                        Publish(entry, status);
                        Changed();
                    }
                    break;
                case "staged":
                    lock (_gate)
                    {
                        if (entry.State != QueueState.Canceled)
                        {
                            entry.State = QueueState.Staged;
                            entry.SwitchAsked = false;
                        }
                        Changed();
                    }
                    break;
                case "failed":
                    Settle(entry, StoreReply(status, "error"), StoreReply(status, "message"));
                    break;
                default:
                    Advance(entry, QueueState.Running, QueueState.Queued);
                    break;
            }
        }

        // A build that is in its place counts, also after a pause or a cancel.
        private static void Publish(QueueEntry entry, JsonObject generation)
        {
            entry.State = QueueState.Finishing;
            entry.Error = "";
            entry.Message = "";
            entry.SwitchAsked = false;
            JsonObject installed = new();
            foreach (string name in new[] { "hash", "version", "launchExe", "launchCommand", "launchDirectory", "mayNeedSteam", "namespace", "item" })
            {
                if (generation[name] is { } value)
                    installed[name] = value.DeepClone();
            }
            entry.Installed = installed;
        }

        private void Settle(QueueEntry entry, string error, string message)
        {
            lock (_gate)
            {
                if (entry.State != QueueState.Running)
                    return;
                if (error == "network")
                {
                    int delay = (int)Math.Min(LastRetryMs, (long)FirstRetryMs << Math.Min(entry.Failures, 6));
                    entry.Failures++;
                    Later(entry, QueueState.Queued, delay, error, "");
                }
                else if (error == "busy")
                    Later(entry, QueueState.Queued, BusyRetryMs, "", message);
                else
                    Fail(entry, QueueState.Running, error, message);
            }
        }

        private void Fail(QueueEntry entry, QueueState from, string error, string message)
        {
            lock (_gate)
            {
                if (entry.State != from)
                    return;
                entry.State = QueueState.Failed;
                entry.Error = error;
                entry.Message = message;
                Changed();
            }
        }

        private void Later(QueueEntry entry, QueueState state, int delay, string error, string message)
        {
            lock (_gate)
            {
                if (entry.State != state && entry.State != QueueState.Running)
                    return;
                entry.State = state;
                entry.RetryAt = Environment.TickCount64 + delay;
                entry.Error = error;
                entry.Message = message;
                Changed();
            }
        }

        private void Switch(QueueEntry entry)
        {
            JsonObject reply = _call(entry.Store, "installSwitch", new JsonObject { ["root"] = entry.Root, ["operation"] = entry.Operation });
            bool published = Ok(reply) && StoreReply(reply, "result") == "published";
            string state = published ? "" : StoreReply(Folder(entry, out _), "state");
            lock (_gate)
            {
                if (published)
                    Publish(entry, reply);
                else if (entry.State == QueueState.Staged)
                {
                    entry.InPlace = state == "switching";
                    if (Ok(reply) || state == "downloading")
                        Requeue(entry);
                    else if (StoreReply(reply, "error") == "busy")
                        Later(entry, QueueState.Staged, BusyRetryMs, "", StoreReply(reply, "message"));
                    else
                    {
                        entry.SwitchAsked = false;
                        entry.Message = StoreReply(reply, "message") is { Length: > 0 } why ? why : "The update could not be finished.";
                    }
                }
                Changed();
            }
        }

        private void Discard(QueueEntry entry, JsonObject folder)
        {
            bool ours = StoreReply(folder, "operation") == entry.Operation;
            if (ours && StoreReply(folder, "state") == "published")
            {
                lock (_gate)
                {
                    Publish(entry, folder);
                    Changed();
                }
                return;
            }
            if (entry.Kind == InstallKind.Install)
            {
                if (!ours && Taken(entry, folder) != null || RemoveFolder(entry.Root))
                    Forget(entry);
                else if (entry.Failures++ < MaxRemoveAttempts)
                    Later(entry, QueueState.Canceled, BusyRetryMs, "", "The files are still in use.");
                else
                    Fail(entry, QueueState.Canceled, "", "Some files in " + entry.Root + " could not be deleted. Close what uses them, then cancel again.");
                return;
            }

            JsonObject reply = _call(entry.Store, "installCancel", new JsonObject { ["root"] = entry.Root, ["operation"] = entry.Operation });
            if (!Ok(reply))
            {
                if (StoreReply(reply, "error") == "busy" || entry.Failures++ < MaxRemoveAttempts)
                    Later(entry, QueueState.Canceled, BusyRetryMs, "", StoreReply(reply, "message"));
                else
                    Fail(entry, QueueState.Canceled, "", StoreReply(reply, "message"));
                return;
            }

            // An earlier cancel can have left the game half changed, and then this one has nothing to undo.
            string result = StoreReply(Folder(entry, out _), "state") == "unpublished" ? "repair" : StoreReply(reply, "result");
            switch (result)
            {
                case "switching":
                    lock (_gate)
                    {
                        entry.State = QueueState.Staged;
                        entry.SwitchAsked = true;
                        Changed();
                    }
                    break;
                case "repair":
                    lock (_gate)
                    {
                        entry.Id = Guid.NewGuid().ToString("N");
                        entry.Kind = InstallKind.Repair;
                        entry.State = QueueState.Failed;
                        entry.Incomplete = true;
                        entry.Message = "The canceled download left this game incomplete. Repair it to play again.";
                        Changed();
                    }
                    break;
                default:
                    Forget(entry);
                    break;
            }
        }

        private void Forget(QueueEntry entry)
        {
            lock (_gate)
            {
                _entries.Remove(entry);
                Changed();
            }
        }

        private static bool RemoveFolder(string root)
        {
            try
            {
                if (Directory.Exists(root))
                    StoreInstaller.DeleteFolder(root);
                return true;
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                Utils.LogError("[stores] A canceled download was not removed: " + failure.Message);
                return false;
            }
        }

        private bool Advance(QueueEntry entry, QueueState from, QueueState to)
        {
            lock (_gate)
            {
                if (entry.State != from)
                    return false;
                entry.State = to;
                entry.Error = "";
                entry.Message = "";
                Changed();
                return true;
            }
        }

        // Null without a problem when another process or call is in the folder.
        private JsonObject Folder(QueueEntry entry, out string problem)
        {
            JsonObject folder = _call(entry.Store, "folderState", new JsonObject { ["root"] = entry.Root });
            problem = Ok(folder) ? null : StoreReply(folder, "message");
            return problem == null && !(folder["busy"] is JsonValue busy && busy.TryGetValue(out bool held) && held) ? folder : null;
        }

        private static bool Ok(JsonObject reply) => reply["ok"] is JsonValue value && value.TryGetValue(out bool good) && good;

        private static string StoreReply(JsonObject reply, string name) =>
            reply?[name] is JsonValue value && value.TryGetValue(out string text) ? text : "";

        private static long StoreNumber(JsonObject reply, string name) =>
            reply[name] is JsonValue value && value.TryGetValue(out long number) ? number : 0;
    }
}
