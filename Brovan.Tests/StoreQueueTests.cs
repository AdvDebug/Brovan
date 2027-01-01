using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using Brovan.Stores;
using Xunit;

namespace Brovan.Tests
{
    public sealed class StoreQueueTests : IDisposable
    {
        private readonly string _home = Path.Combine(Path.GetTempPath(), "brovan-queue-" + Guid.NewGuid().ToString("N"));
        private readonly Door _door = new();
        private StoreQueue _queue;

        public StoreQueueTests()
        {
            Directory.CreateDirectory(_home);
            _queue = Start();
        }

        public void Dispose()
        {
            End();
            Directory.Delete(_home, true);
        }

        private StoreQueue Start() => new(_home, _door.Call, _door.Wait);

        private void End()
        {
            _queue.Stop();
            _door.Call(null, "installStop", new JsonObject());
            Assert.True(_queue.Join(10_000));
        }

        private string Folder(string app) => Path.Combine(_home, "games", app);

        private JsonObject Ask(string op, JsonObject request)
        {
            using JsonDocument document = JsonDocument.Parse(request.ToJsonString());
            return JsonNode.Parse(_queue.Execute(op, document.RootElement)).AsObject();
        }

        private string Add(string app, string kind = "install") => (string)Ask("queueAdd", new JsonObject
        {
            ["entry"] = new JsonObject { ["store"] = "steam", ["app"] = app, ["title"] = app, ["root"] = Folder(app), ["kind"] = kind },
        })["id"];

        private void Tell(string op, string id) => Ask(op, new JsonObject { ["id"] = id });

        private JsonObject[] Entries() => Ask("queueList", new JsonObject())["entries"].AsArray().Select(entry => entry.AsObject()).ToArray();

        private JsonObject Entry(string id) => Entries().SingleOrDefault(entry => (string)entry["id"] == id);

        private JsonObject Until(string id, string state)
        {
            JsonObject entry = null;
            Assert.True(SpinWait.SpinUntil(() => (string)(entry = Entry(id))?["state"] == state, 10_000), "still " + entry?["state"]);
            return entry;
        }

        private void UntilGone(string id) => Assert.True(SpinWait.SpinUntil(() => Entry(id) == null, 10_000));

        [Fact]
        public void AFinishedGameWaitsForTheLibrary()
        {
            string id = Add("10");
            Until(id, "running");
            _door.Finish("done");
            Assert.Equal("game.exe", (string)Until(id, "finishing")["installed"]["launchExe"]);

            End();
            _queue = Start();
            Until(id, "finishing");
            Tell("queueConfirm", id);
            Until(id, "done");
        }

        [Fact]
        public void APauseBeforeTheDownloadBeginsStopsIt()
        {
            _door.Preparing.Reset();
            string id = Add("10");
            Until(id, "running");
            Tell("queuePause", id);
            _door.Preparing.Set();
            Assert.True(SpinWait.SpinUntil(() => _door.Stops.Contains("steam:10#" + id), 10_000));
            Assert.Equal("paused", (string)Entry(id)["state"]);
            Tell("queueResume", id);
            Until(id, "running");
        }

        [Fact]
        public void ACancelRemovesTheUnfinishedFolder()
        {
            string id = Add("10");
            Until(id, "running");
            Assert.True(SpinWait.SpinUntil(() => Directory.Exists(Folder("10")), 10_000));
            Tell("queueCancel", id);
            UntilGone(id);
            Assert.False(Directory.Exists(Folder("10")));
        }

        [Fact]
        public void ACancelDoesNotWaitForAnotherDownload()
        {
            string running = Add("10");
            Until(running, "running");
            string waiting = Add("20");
            Tell("queueCancel", waiting);
            UntilGone(waiting);
            Assert.Equal("running", (string)Entry(running)["state"]);
        }

        [Fact]
        public void AFinishedDownloadWinsOverACancel()
        {
            string id = Add("10");
            Until(id, "running");
            _door.IgnoreStops = true;
            Tell("queueCancel", id);
            _door.Finish("done");
            Until(id, "finishing");
            Assert.True(Directory.Exists(Folder("10")));
        }

        [Fact]
        public void AFolderWithOtherFilesIsLeftAlone()
        {
            Directory.CreateDirectory(Folder("10"));
            string own = Path.Combine(Folder("10"), "own.txt");
            File.WriteAllText(own, "own");
            string id = Add("10");
            Assert.Contains("other files", (string)Until(id, "failed")["message"]);
            Tell("queueCancel", id);
            UntilGone(id);
            Assert.True(File.Exists(own));
        }

        [Fact]
        public void WithoutTheStoreTheNextGameGoesOn()
        {
            string lost = Add("10");
            Until(lost, "running");
            string next = Add("20");
            _door.Finish("failed", "network");
            Until(next, "running");
            Assert.Equal("network", (string)Until(lost, "queued")["error"]);
        }

        [Fact]
        public void DownloadNowStopsTheOtherOne()
        {
            string first = Add("10");
            Until(first, "running");
            string second = Add("20");
            Tell("queueFirst", second);
            Until(second, "running");
            Assert.Equal("queued", (string)Entry(first)["state"]);
            _door.Finish("done");
            Until(first, "running");
        }

        [Fact]
        public void AnUpdateWaitsForTheGameToClose()
        {
            _door.Install(Folder("10"), "older:install");
            string id = Add("10", "update");
            Until(id, "running");
            _door.Finish("staged");
            Until(id, "staged");
            Assert.Equal(0, _door.Switches);
            Tell("queueSwitch", id);
            Until(id, "finishing");
            Assert.Equal(1, _door.Switches);
        }

        [Fact]
        public void AnUpdateThatCannotBeFinishedSaysWhyAndWaits()
        {
            _door.Install(Folder("10"), "older:install");
            _door.SwitchProblem = "a.dll is in the way of the update.";
            string id = Add("10", "update");
            Until(id, "running");
            _door.Finish("staged");
            Until(id, "staged");
            Tell("queueSwitch", id);
            Assert.True(SpinWait.SpinUntil(() => (string)Entry(id)["message"] == _door.SwitchProblem, 10_000));
            Assert.False((bool)Entry(id)["switchAsked"]);
            Assert.Equal(1, _door.Switches);

            _door.SwitchProblem = null;
            Tell("queueResume", id);
            Until(id, "finishing");
        }

        [Fact]
        public void ADamagedListIsKeptAside()
        {
            End();
            string list = Path.Combine(_home, "downloads.json");
            File.WriteAllText(list, "{\"entries\":[");
            _queue = Start();
            Assert.Empty(Entries());
            Assert.Equal("{\"entries\":[", File.ReadAllText(list + ".broken"));
        }

        [Fact]
        public void AListInUseIsNotReplaced()
        {
            string id = Add("10");
            Until(id, "running");
            End();
            using (new FileStream(Path.Combine(_home, "downloads.json"), FileMode.Open, FileAccess.Read, FileShare.None))
            {
                _queue = Start();
                Thread.Sleep(500);
            }
            Until(id, "running");
        }

        [Fact]
        public void ACancelThatBreaksTheGameAsksForARepair()
        {
            _door.Install(Folder("10"), "older:install");
            _door.CancelResult = "repair";
            string id = Add("10", "repair");
            Until(id, "running");
            Tell("queueCancel", id);
            UntilGone(id);
            JsonObject left = Assert.Single(Entries());
            Assert.Equal("repair", (string)left["kind"]);
            Assert.Equal("failed", (string)left["state"]);
            Assert.True(Directory.Exists(Folder("10")));

            _door.Break(Folder("10"));
            _door.CancelResult = "nothing";
            Tell("queueCancel", (string)left["id"]);
            Assert.True(SpinWait.SpinUntil(() => Entries() is [var only] && (string)only["id"] != (string)left["id"], 10_000));
            Assert.True((bool)Assert.Single(Entries())["incomplete"]);
        }

        [Fact]
        public void AFolderInUseKeepsTheSwitchWaiting()
        {
            _door.Install(Folder("10"), "older:install");
            _door.SwitchProblem = "In use.";
            _door.SwitchError = "busy";
            string id = Add("10", "update");
            Until(id, "running");
            _door.Finish("staged");
            Until(id, "staged");
            Tell("queueSwitch", id);
            Assert.True(SpinWait.SpinUntil(() => (string)Entry(id)["message"] == "In use.", 10_000));
            Assert.True((bool)Entry(id)["switchAsked"]);
        }

        [Fact]
        public void ACutOffDownloadGoesOnAtTheNextStart()
        {
            string id = Add("10");
            Until(id, "running");
            End();
            _queue = Start();
            Until(id, "running");
            Assert.Equal(id + ":install", _door.Operation(Folder("10")));
        }

        [Fact]
        public void ASecondListWaitsForTheFirst()
        {
            string id = Add("10");
            Until(id, "running");
            StoreQueue first = _queue;
            _queue = Start();
            Thread reader = new(() => Until(id, "running")) { IsBackground = true };
            reader.Start();
            Assert.False(reader.Join(500));
            first.Stop();
            _door.Call(null, "installStop", new JsonObject());
            Assert.True(first.Join(10_000));
            Assert.True(reader.Join(10_000));
        }

        private sealed class Door
        {
            public readonly ManualResetEventSlim Preparing = new(true);
            public readonly List<string> Stops = new();
            public string CancelResult = "restored";
            public volatile string SwitchProblem;
            public volatile string SwitchError = "failed";
            public volatile bool IgnoreStops;
            public int Switches;
            private readonly object _gate = new();
            private readonly Dictionary<string, (string State, string Operation)> _folders = new();
            private readonly ManualResetEventSlim _ended = new(true);
            private string _key = "", _state = "idle", _error = "", _root = "", _operation = "";

            public void Install(string root, string operation)
            {
                Directory.CreateDirectory(Path.Combine(root, StoreInstaller.StateDirectory));
                lock (_gate)
                    _folders[root] = ("published", operation);
            }

            public void Break(string root)
            {
                lock (_gate)
                    _folders[root] = ("unpublished", "lost:repair");
            }

            public string Operation(string root)
            {
                lock (_gate)
                    return _folders[root].Operation;
            }

            public bool Wait(int milliseconds) => _ended.Wait(milliseconds);

            public void Finish(string state, string error = "")
            {
                lock (_gate)
                {
                    _state = state;
                    _error = error;
                    if (state is "done" or "staged")
                        _folders[_root] = (state == "done" ? "published" : "staged", _operation);
                    _ended.Set();
                }
            }

            public JsonObject Call(string store, string op, JsonObject work)
            {
                if (op == "install")
                    Preparing.Wait(10_000);
                lock (_gate)
                {
                    string root = (string)work["root"], kind = (string)work["kind"];
                    switch (op)
                    {
                        case "folderState":
                            (string state, string operation) = _folders.GetValueOrDefault(root, ("none", null));
                            return Generation(state, operation);
                        case "install":
                            _root = root;
                            _operation = (string)work["request"] + ":" + kind;
                            _key = store + ":" + (string)work["game"]["app"] + "#" + (string)work["request"];
                            _state = "running";
                            _ended.Reset();
                            Directory.CreateDirectory(Path.Combine(root, StoreInstaller.StateDirectory));
                            if (kind == "install")
                                _folders[root] = ("unpublished", _operation);
                            return new JsonObject { ["ok"] = true, ["key"] = _key };
                        case "installStatus":
                            JsonObject status = Generation(_state, _operation);
                            status["key"] = _key;
                            status["error"] = _error;
                            return status;
                        case "installStop":
                            string key = (string)work["key"];
                            Stops.Add(key);
                            if (!IgnoreStops && _state == "running" && (key == null || key == _key))
                            {
                                _state = "stopped";
                                _ended.Set();
                            }
                            break;
                        case "installSwitch":
                            Switches++;
                            if (SwitchProblem != null)
                                return new JsonObject { ["ok"] = false, ["error"] = SwitchError, ["message"] = SwitchProblem };
                            _folders[root] = ("published", (string)work["operation"]);
                            JsonObject switched = Generation("published", (string)work["operation"]);
                            switched["result"] = "published";
                            return switched;
                        case "installCancel":
                            return new JsonObject { ["ok"] = true, ["result"] = CancelResult };
                    }
                    return new JsonObject { ["ok"] = true };
                }
            }

            private static JsonObject Generation(string state, string operation) => new()
            {
                ["ok"] = true, ["busy"] = false, ["state"] = state, ["operation"] = operation, ["launchExe"] = "game.exe",
            };
        }
    }
}
