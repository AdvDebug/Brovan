using System;
using System.IO;
using System.Linq;
using Brovan.Stores;
using Xunit;

namespace Brovan.Tests
{
    public sealed class SteamStartTests : IDisposable
    {
        private const uint App = 977400;

        private readonly string _steam = Path.Combine(Path.GetTempPath(), "brovan-steam-" + Guid.NewGuid().ToString("N"));

        public SteamStartTests()
        {
            Directory.CreateDirectory(Path.Combine(_steam, "logs"));
            File.WriteAllText(Path.Combine(_steam, "Steam.exe"), "");
        }

        public void Dispose() => Directory.Delete(_steam, true);

        private string Manifest(uint app) => Path.Combine(_steam, "steamapps", $"appmanifest_{app}.acf");

        private static SteamContainer Build(string version = "20251965", string folder = "") => new(version, "Game.exe", "", "", new()
        {
            new SteamDepot(977401, 5449165479489204714, new ProtoWriter().Message(1, new ProtoWriter().String(1, "a").UInt(2, 40))
                .Message(1, new ProtoWriter().String(1, "b").UInt(2, 2)).Written.ToArray()),
            new SteamDepot(977500, 7, Array.Empty<byte>(), 977499),
        }, folder);

        [Fact]
        public void SteamGetsTheGameAsInstalledAndLosesItAfterwards()
        {
            SteamHandoff handoff = SteamHandover.Prepare(_steam, App, "Say \"Hi\": Again", 76561190000000001, " -windowed ", Build(folder: "Say Hi"));
            Assert.EndsWith("Steam.exe", handoff.Image);
            Assert.EndsWith(" -applaunch 977400 -windowed", handoff.Arguments);
            Assert.Equal("C:\\Program Files (x86)\\Steam\\steamapps\\common\\Say Hi", handoff.GuestRoot);

            KeyValues state = KeyValues.ParseText(File.ReadAllBytes(Manifest(App))).Node("AppState");
            Assert.Equal(("977400", "Say \"Hi\": Again", "4", "Say Hi", "42", "20251965", "76561190000000001"), (state.Text("appid"), state.Text("name"),
                state.Text("StateFlags"), state.Text("installdir"), state.Text("SizeOnDisk"), state.Text("buildid"), state.Text("LastOwner")));
            KeyValues depot = state.Node("InstalledDepots").Node("977401");
            Assert.Equal(("5449165479489204714", "42", null), (depot.Text("manifest"), depot.Text("size"), depot.Text("dlcappid")));
            Assert.Equal("977499", state.Node("InstalledDepots").Node("977500").Text("dlcappid"));

            Assert.False(SteamHandover.Finish(_steam, App, "20251965"));
            Assert.False(File.Exists(Manifest(App)));
        }

        [Fact]
        public void WhatAKilledSessionLeftIsRemovedAtTheNextStart()
        {
            SteamHandover.Prepare(_steam, 1, "One", 1, "", Build());
            SteamHandover.Prepare(_steam, 2, "Two", 1, "", Build());
            Assert.Equal((false, true), (File.Exists(Manifest(1)), File.Exists(Manifest(2))));
        }

        [Fact]
        public void AGameThatSteamInstalledStaysSteams()
        {
            Directory.CreateDirectory(Path.Combine(_steam, "steamapps"));
            File.WriteAllText(Manifest(App), "own");
            Assert.Null(SteamHandover.Prepare(_steam, App, "Game", 1, "", Build()).GuestRoot);
            Assert.False(SteamHandover.Finish(_steam, App, "1"));
            Assert.Equal("own", File.ReadAllText(Manifest(App)));
        }

        [Fact]
        public void AnotherBuildInSteamsManifestIsNoticed()
        {
            SteamHandover.Prepare(_steam, App, "Game", 1, "", Build("100"));
            File.WriteAllText(Manifest(App), File.ReadAllText(Manifest(App)).Replace("\"100\"", "\"101\""));
            Assert.True(SteamHandover.Finish(_steam, App, "100"));
        }

        [Theory]
        [InlineData("Half-Life 2: Episode One", "Half-Life 2 Episode One")]
        [InlineData("Wait...", "Wait")]
        [InlineData("..", null)]
        [InlineData("???", null)]
        [InlineData("", null)]
        public void FolderNamesHoldOnlyWhatWindowsAllows(string title, string folder) => Assert.Equal(folder, SteamHandover.FolderName(title));

        private static SteamAnswer Read(long sameMs, string bootstrap = "", string connection = "", string console = "", string process = "", string cloud = "")
        {
            static string[] Lines(string text) => text.Split('\n').Select(line => line.Trim()).ToArray();
            return SteamProgress.Read(App, new SteamLogs(Lines(bootstrap), Lines(connection), Lines(console), Lines(process), Lines(cloud)), sameMs);
        }

        private const string Up = "[2026-12-28 00:48:29] Client version: 1797911173";
        private const string Trying = Up + """

            [2026-12-28 00:48:50] [Logged Off, 4, 0] [U:1:7] LogOn() called; not connected yet, scheduling connection. Schedule init returned 1
            [2026-12-28 00:48:50] [Connected, 4, 3] [U:1:7] Logging on [U:1:7]
            """;
        private const string SignedIn = Trying + """

            [2026-12-28 00:48:51] [Logging On, 4, 3] [U:1:7] RecvMsgClientLogOnResponse() : [U:1:7] 'OK'
            [2026-12-28 00:48:51] [Logged On, 4, 3] [U:1:7] RecvMsgClientLogOnResponse() : processing complete
            """;
        private const string Checking = """
            [2026-12-28 00:48:58] GameAction [AppID 977400, ActionID 1] : LaunchApp changed task to SynchronizingCloud with ""
            [2026-12-28 00:49:04] GameAction [AppID 977400, ActionID 1] : LaunchApp changed task to ShowInterstitials with ""
            [2026-12-28 00:49:04] GameAction [AppID 977400, ActionID 1] : LaunchApp waiting for user response to ShowInterstitials ""
            """;
        private const string Launching = Checking + """

            [2026-12-28 00:49:09] GameAction [AppID 977400, ActionID 1] : LaunchApp continues with user response "ShowInterstitials"
            [2026-12-28 00:49:09] GameAction [AppID 977400, ActionID 1] : LaunchApp changed task to CreatingProcess with ""
            """;
        private const string Playing = """
            [2026-12-28 00:49:11] AppID 977400 adding PID 15943 as a tracked process ""C:\Program Files (x86)\Steam\steamapps\common\Game\Game.exe""
            """;
        private const string Ended = Playing + """

            [2026-12-28 00:49:45] AppID 977400 no longer tracking PID 15943, exit code -1073741819
            [2026-12-28 00:49:45] Remove 977400 from running list
            """;

        [Fact]
        public void EachStepNeedsSteamsOwnLine()
        {
            Assert.Equal(SteamStep.Starting, Read(0).Step);
            Assert.Equal(SteamStep.SigningIn, Read(0, connection: Up).Step);
            Assert.Equal(SteamStep.SigningIn, Read(0, connection: Trying).Step);
            Assert.Equal(SteamStep.Checking, Read(0, connection: SignedIn).Step);
            Assert.Equal(SteamStep.Checking, Read(0, connection: SignedIn, console: Checking).Step);
            Assert.Equal(SteamStep.Launching, Read(0, connection: SignedIn, console: Launching).Step);
            Assert.Equal(SteamStep.Running, Read(0, connection: SignedIn, console: Launching, process: Playing).Step);
            Assert.Equal(SteamStep.Checking, Read(0, connection: SignedIn, console: Launching.Replace("977400", "1")).Step);
        }

        [Fact]
        public void AnUpdateCountsUntilSteamStartsAgain()
        {
            const string Download = """
                [2026-12-25 18:00:00] Startup - Steam Client launched with: "C:\Program Files (x86)\Steam\steam.exe" -silent
                [2026-12-25 18:00:03] Downloading update (12,345 of 344,064 KB)...
                """;
            SteamAnswer answer = Read(0, bootstrap: Download);
            Assert.Equal((SteamStep.Updating, 12345, 344064), (answer.Step, answer.DoneKb, answer.TotalKb));
            Assert.Equal(SteamStep.Starting, Read(0, bootstrap: Download + "\n[2026-12-25 18:01:00] Startup - Steam Client launched with: steam.exe").Step);
            Assert.Equal(SteamNotice.Offline, Read(0, bootstrap: "[2026-12-25 18:00:00] Error: Steam needs to be online to update.").Notice);
        }

        [Fact]
        public void NoticesWaitUntilTheyAreTrue()
        {
            Assert.Equal((SteamNotice.None, 5000), (Read(0, connection: SignedIn, console: Checking).Notice, Read(0, connection: SignedIn, console: Checking).AgainMs));
            Assert.Equal(SteamNotice.Question, Read(5000, connection: SignedIn, console: Checking).Notice);
            Assert.Equal(SteamNotice.None, Read(5000, connection: SignedIn, console: Launching).Notice);
            Assert.Equal((SteamNotice.None, 4000), (Read(6000, connection: Up).Notice, Read(6000, connection: Up).AgainMs));
            Assert.Equal(SteamNotice.SignIn, Read(10000, connection: Up).Notice);
            Assert.Equal(SteamNotice.None, Read(10000, connection: Trying).Notice);
            Assert.Equal(SteamNotice.SignIn, Read(0, connection: Trying + "\n[..] [Logging On, 4, 3] [U:1:7] RecvMsgClientLogOnResponse() : [U:1:7] 'Invalid Password'").Notice);
            Assert.Equal(SteamNotice.Offline, Read(0, connection: Trying + "\n[..] Connectivity test: result=NoLAN (), prev=Unknown, in progress=0").Notice);
            Assert.Equal(SteamNotice.Slow, Read(60000, connection: SignedIn, console: Launching).Notice);
            Assert.Equal((SteamNotice.None, 0), (Read(90000, connection: SignedIn, process: Playing).Notice, Read(90000, connection: SignedIn, process: Playing).AgainMs));
        }

        [Fact]
        public void TheSaveEndsWhenSteamSaysSo()
        {
            const string Earlier = "[2026-12-28 00:48:53] [AppID 977400] Upload complete, result OK\n";
            const string Begun = Earlier + "[2026-12-28 00:49:46] [AppID 977400] Starting sync (up,AC Exit,)\n";
            const string Sending = Begun + "[2026-12-28 00:49:46] [AppID 977400] Need to upload file Computer Lunch/Player.log\n";

            SteamAnswer quiet = Read(0, process: Ended, cloud: Earlier);
            Assert.Equal((SteamStep.Saving, SteamCloud.None, false, -1073741819), (quiet.Step, quiet.Cloud, quiet.Close, quiet.ExitCode));
            Assert.Equal((SteamCloud.None, true), Close(Read(3000, process: Ended, cloud: Earlier)));
            Assert.Equal((SteamCloud.Saving, false), Close(Read(0, process: Ended, cloud: Begun)));
            Assert.Equal((SteamCloud.Saved, true), Close(Read(3000, process: Ended, cloud: Begun)));
            Assert.Equal((SteamCloud.Saving, false), Close(Read(59999, process: Ended, cloud: Sending)));
            Assert.Equal((SteamCloud.Unknown, true), Close(Read(60000, process: Ended, cloud: Sending)));
            Assert.Equal((SteamCloud.Saved, true), Close(Read(0, process: Ended, cloud: Sending + "[2026-12-28 00:49:50] [AppID 977400] Upload complete, result OK")));
            Assert.Equal((SteamCloud.Failed, true), Close(Read(0, process: Ended, cloud: Sending + "[2026-12-28 00:49:50] [AppID 977400] Upload complete, result Timeout")));

            static (SteamCloud, bool) Close(SteamAnswer answer) => (answer.Cloud, answer.Close);
        }

        [Fact]
        public void OnlyLinesAfterTheMarkCountAlsoWhenTheLogTurnsOver()
        {
            string log = Path.Combine(_steam, "logs", "gameprocess_log.txt");
            File.WriteAllText(log, Ended + "\n");
            SteamMarks marks = SteamProgress.Mark(_steam);
            Assert.Equal(SteamStep.Starting, SteamProgress.Read(_steam, App, marks, 0).Step);
            File.AppendAllText(log, Playing + "\n");
            Assert.Equal(SteamStep.Running, SteamProgress.Read(_steam, App, marks, 0).Step);
            File.Move(log, Path.Combine(_steam, "logs", "gameprocess_log.previous.txt"));
            File.WriteAllText(log, "");
            Assert.Equal(SteamStep.Running, SteamProgress.Read(_steam, App, marks, 0).Step);
        }
    }
}
