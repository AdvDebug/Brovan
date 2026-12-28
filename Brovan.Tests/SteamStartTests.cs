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
            SteamHandoff handoff = SteamHandover.Prepare(_steam, App, "Say \"Hi\": Again", 76561190000000001, " -windowed ", SteamPurpose.Play, () => Build(folder: "Say Hi"));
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
            SteamHandover.Prepare(_steam, 1, "One", 1, "", SteamPurpose.Play, () => Build());
            SteamHandover.Prepare(_steam, 2, "Two", 1, "", SteamPurpose.Play, () => Build());
            Assert.Equal((false, true), (File.Exists(Manifest(1)), File.Exists(Manifest(2))));
        }

        [Fact]
        public void AGameThatSteamInstalledStaysSteams()
        {
            Directory.CreateDirectory(Path.Combine(_steam, "steamapps"));
            File.WriteAllText(Manifest(App), "own");
            Assert.True(SteamHandover.IsSteamsOwn(_steam, App));
            Assert.Null(SteamHandover.Prepare(_steam, App, "Game", 1, "", SteamPurpose.Play, () => throw new InvalidOperationException()).GuestRoot);
            Assert.False(SteamHandover.Finish(_steam, App, "1"));
            Assert.Equal("own", File.ReadAllText(Manifest(App)));
        }

        [Fact]
        public void AFolderIsAskedForSteamsLibraries()
        {
            Assert.False(SteamHandover.HoldsSteamFile(_steam));
            Directory.CreateDirectory(Path.Combine(_steam, "Game_Data", "Plugins"));
            File.WriteAllText(Path.Combine(_steam, "Game_Data", "Plugins", "Steam_API64.dll"), "");
            Assert.True(SteamHandover.HoldsSteamFile(_steam));
        }

        [Fact]
        public void AnotherBuildInSteamsManifestIsNoticed()
        {
            SteamHandover.Prepare(_steam, App, "Game", 1, "", SteamPurpose.Play, () => Build("100"));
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
        private const string Preparing = "[2026-12-28 03:03:55] GameAction [AppID 977400, ActionID 1] : LaunchApp changed task to RunningInstallScript with \"\"";
        private const string SavesDiffer = """
            [2026-12-28 00:48:58] GameAction [AppID 977400, ActionID 1] : LaunchApp changed task to SynchronizingCloud with ""
            [2026-12-28 00:48:59] GameAction [AppID 977400, ActionID 1] : LaunchApp waiting for user response to SynchronizingCloud ""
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
            Assert.Equal((SteamStep.Checking, 2000), (Read(0, connection: SignedIn, console: Preparing).Step, Read(0, connection: SignedIn, console: Preparing).AgainMs));
            Assert.Equal((SteamStep.Preparing, SteamNotice.None), (Read(120000, connection: SignedIn, console: Preparing).Step, Read(120000, connection: SignedIn, console: Preparing).Notice));
            Assert.Equal(SteamNotice.Saves, Read(5000, connection: SignedIn, console: SavesDiffer).Notice);
            Assert.Equal(SteamNotice.None, Read(5000, connection: SignedIn, console: Launching).Notice);
            Assert.Equal((SteamNotice.None, 4000), (Read(6000, connection: Up).Notice, Read(6000, connection: Up).AgainMs));
            Assert.Equal(SteamNotice.SignIn, Read(10000, connection: Up).Notice);
            Assert.Equal(Read(0, connection: Up).Stamp, Read(0, connection: Up + "\n[..] [Connected, 0, 7] [U:1:0] RecvMsgClientLogOnResponse() : 'Try another CM' / 'Failure', ignored since we're not waiting").Stamp);
            Assert.Equal(SteamNotice.None, Read(10000, connection: Trying).Notice);
            Assert.Equal(SteamNotice.SignIn, Read(0, connection: Trying + "\n[..] [Logging On, 4, 3] [U:1:7] RecvMsgClientLogOnResponse() : [U:1:7] 'Invalid Password'").Notice);
            Assert.Equal(SteamNotice.Offline, Read(0, connection: Trying + "\n[..] Connectivity test: result=NoLAN (), prev=Unknown, in progress=0").Notice);
            Assert.Equal(SteamNotice.Slow, Read(60000, connection: SignedIn, console: Launching).Notice);
            const string Action = "[2026-12-28 00:49:10] GameAction [AppID 977400, ActionID 1] : LaunchApp ";
            string refused = Launching + "\n" + Action + "failed with AppError_51 with \"\"";
            Assert.Equal(SteamNotice.Refused, Read(0, connection: SignedIn, console: refused).Notice);
            Assert.Equal(SteamNotice.Refused, Read(0, connection: SignedIn, console: refused + "\n" + Action + "changed task to Completed with \"\"").Notice);
            Assert.Equal(SteamNotice.None, Read(0, connection: SignedIn, console: refused + "\n" + Preparing.Replace("ActionID 1", "ActionID 2")).Notice);
            Assert.Equal((SteamNotice.None, 0), (Read(90000, connection: SignedIn, process: Playing).Notice, Read(90000, connection: SignedIn, process: Playing).AgainMs));
        }

        [Fact]
        public void SteamInstallsItselfWithoutBecomingSlow()
        {
            const string Begun = """
                [2026-12-28 06:12:24] Startup - Steam Client launched with: C:\Steam\steam.exe -silent
                [2026-12-28 06:12:25] Downloaded new manifest: /steam_client_win64 version 1797911173, installed version 0, existing pending version 0
                [2026-12-28 06:12:25] Download Complete.
                [2026-12-28 06:12:26] Extracting package...
                """;
            SteamAnswer answer = Read(120_000, bootstrap: Begun);
            Assert.Equal((SteamStep.Installing, SteamNotice.None, true), (answer.Step, answer.Notice, answer.First));
            Assert.Equal(SteamNotice.Slow, Read(600_000, bootstrap: Begun).Notice);
            Assert.Equal(SteamStep.Installing, Read(0, bootstrap: Begun + "\n[2026-12-28 06:13:34] Installing update...").Step);
            Assert.False(Read(0, bootstrap: Begun.Replace("installed version 0", "installed version 1769731672")).First);
            Assert.Equal(SteamStep.Starting, Read(0, bootstrap: Begun + "\n[2026-12-28 06:15:40] Update complete, launching Steam...").Step);
        }

        [Fact]
        public void TheSaveEndsWhenSteamSaysSo()
        {
            const string Earlier = "[2026-12-28 00:48:53] [AppID 977400] Upload complete, result OK\n";
            const string Begun = Earlier + "[2026-12-28 00:49:46] [AppID 977400] Starting sync (up,AC Exit,)\n";
            const string Compared = Begun + "[2026-12-28 00:49:48] [AppID 977400] Currently already synced to global change number '47', should be nothing to download\n";
            const string Sending = Compared + "[2026-12-28 00:49:48] [AppID 977400] Need to upload file Computer Lunch/Player.log\n";
            const string Forgetting = Compared + "[2026-12-28 00:49:48] [AppID 977400] Need to forget file Computer Lunch/Old.log\n";

            SteamAnswer quiet = Read(0, process: Ended, cloud: Earlier);
            Assert.Equal((SteamStep.Saving, SteamCloud.None, false, -1073741819), (quiet.Step, quiet.Cloud, quiet.Close, quiet.ExitCode));
            Assert.Equal((SteamCloud.None, false), Close(Read(4999, process: Ended, cloud: Earlier)));
            Assert.Equal((SteamCloud.None, true), Close(Read(5000, process: Ended, cloud: Earlier)));
            const string Launched = "[2026-12-28 00:49:02] [AppID 977400] Starting sync (AC Launch,down,)\n";
            Assert.Equal((SteamCloud.Saving, false), Close(Read(29999, process: Ended, cloud: Launched)));
            Assert.Equal((SteamCloud.Failed, true), Close(Read(30000, process: Ended, cloud: Launched)));
            Assert.Equal((SteamCloud.Saving, false), Close(Read(119999, process: Ended, cloud: Begun)));
            Assert.Equal((SteamCloud.Failed, true), Close(Read(120000, process: Ended, cloud: Begun)));
            Assert.Equal((SteamCloud.Saving, false), Close(Read(2999, process: Ended, cloud: Compared)));
            Assert.Equal((SteamCloud.Saved, true), Close(Read(3000, process: Ended, cloud: Compared)));
            Assert.Equal((SteamCloud.Saving, false), Close(Read(119999, process: Ended, cloud: Sending)));
            Assert.Equal((SteamCloud.Saving, false), Close(Read(3000, process: Ended, cloud: Forgetting)));
            Assert.Equal((SteamCloud.Failed, true), Close(Read(120000, process: Ended, cloud: Sending)));
            Assert.Equal((SteamCloud.Saved, true), Close(Read(0, process: Ended, cloud: Sending + "[2026-12-28 00:49:50] [AppID 977400] Upload complete, result OK")));
            Assert.Equal((SteamCloud.Failed, true), Close(Read(0, process: Ended, cloud: Sending + "[2026-12-28 00:49:50] [AppID 977400] Upload complete, result Timeout")));

            static (SteamCloud, bool) Close(SteamAnswer answer) => (answer.Cloud, answer.Close);
        }

        [Fact]
        public void TheTimeOfTheGameIsNotTimeWithoutASave()
        {
            string log = Path.Combine(_steam, "logs", "gameprocess_log.txt");
            File.WriteAllText(log, Playing + "\n");
            SteamMarks start = new(0, 0, 0, 0, 0);
            const long Played = 3_600_000;
            SteamAnswer playing = SteamProgress.Read(_steam, App, start, Played);
            File.AppendAllText(log, Ended + "\n");

            SteamAnswer ended = SteamProgress.Read(_steam, App, start, Played, SteamPurpose.Play, playing.Stamp);
            Assert.Equal((SteamStep.Saving, false, 5_000), (ended.Step, ended.Close, ended.AgainMs));
            Assert.True(SteamProgress.Read(_steam, App, start, 5_000, SteamPurpose.Play, ended.Stamp).Close);
            Assert.True(SteamProgress.Read(_steam, App, start, Played).Close);
        }

        [Fact]
        public void AnEarlierSaveIsFinishedWithoutTheGame()
        {
            const string Compared = "[2026-12-27 23:41:29] [AppID 977400] Starting sync (eval,)\n[2026-12-27 23:41:29] [AppID 977400] Eval complete\n";
            const string Sending = "[2026-12-27 23:41:29] [AppID 977400] Need to upload file Computer Lunch/Player.log\n" + Compared;
            Assert.Equal(SteamStep.SigningIn, Sync(0, Trying, "").Step);
            string begun = Trying.Split('\n')[0];
            Assert.Equal((SteamStep.SigningIn, SteamNotice.Slow), (Sync(60000, begun, "").Step, Sync(60000, begun, "").Notice));
            Assert.Equal(SteamNotice.SignIn, Sync(90000, begun, "").Notice);
            Assert.Equal((SteamStep.Saving, SteamCloud.Saving), Of(Sync(0, SignedIn, "")));
            Assert.Equal((SteamStep.Saving, SteamCloud.Saving), Of(Sync(2999, SignedIn, Compared)));
            Assert.Equal((SteamStep.Finished, SteamCloud.Saved), Of(Sync(3000, SignedIn, Compared)));
            Assert.Equal((SteamStep.Saving, SteamCloud.Saving), Of(Sync(3000, SignedIn, Sending)));
            Assert.Equal((SteamStep.Saving, SteamCloud.Saving), Of(Sync(3000, SignedIn, Sending.Replace("upload", "forget"))));
            Assert.Equal((SteamStep.Finished, SteamCloud.Saved), Of(Sync(0, SignedIn, Sending + "[2026-12-27 23:41:32] [AppID 977400] Upload complete, result OK")));
            Assert.Equal((SteamStep.Finished, SteamCloud.Failed), Of(Sync(120000, SignedIn, Sending)));

            static (SteamStep, SteamCloud) Of(SteamAnswer answer) => (answer.Step, answer.Cloud);
            static SteamAnswer Sync(long sameMs, string connection, string cloud) => SteamProgress.Read(App,
                new SteamLogs(Array.Empty<string>(), connection.Split('\n'), Array.Empty<string>(), Array.Empty<string>(), cloud.Split('\n')), sameMs, SteamPurpose.Sync);
        }

        [Fact]
        public void TheSameGameAgainNeedsNoSignIn()
        {
            Assert.Equal("-applaunch 977400 -windowed", SteamHandover.StartArguments(App, " -windowed ", SteamPurpose.Again));
            Assert.EndsWith("-cef-disable-gpu", SteamHandover.StartArguments(App, "-windowed", SteamPurpose.Sync));
            SteamLogs nothing = new(Array.Empty<string>(), Array.Empty<string>(), Array.Empty<string>(), Array.Empty<string>(), Array.Empty<string>());
            Assert.Equal(SteamStep.Checking, SteamProgress.Read(App, nothing, 0, SteamPurpose.Again).Step);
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
