using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Stores;
using Xunit;

namespace Brovan.Tests
{
    public sealed class SteamClientFilesTests : IDisposable
    {
        private const int Piece = 4 << 20;
        private readonly string _folder = Path.Combine(Path.GetTempPath(), "brovan-steam-files-" + Guid.NewGuid().ToString("N"));
        private readonly Dictionary<string, byte[]> _packages = new();
        private readonly byte[] _program = RandomNumberGenerator.GetBytes(5000);
        private readonly byte[] _list;

        public SteamClientFilesTests()
        {
            Directory.CreateDirectory(_folder);
            string big = Add("bins_cef", new byte[2 * Piece + 77].Select((_, i) => (byte)(i * 31 >> 7)).ToArray(), true);
            string small = Add("strings_en_all", RandomNumberGenerator.GetBytes(900), false);
            using MemoryStream zipped = new();
            using (ZipArchive zip = new(zipped, ZipArchiveMode.Create, true))
            using (Stream entry = zip.CreateEntry("Steam.exe", CompressionLevel.NoCompression).Open())
                entry.Write(_program);
            string program = Add("steam_win64_steamrow", zipped.ToArray(), false);
            _list = Encoding.UTF8.GetBytes("\"win64\"\n{\n\"version\" \"1797911173\"\n\"ostype\" \"win10\"\n"
                + big + small + "\"steam_win64\"\n{\n\"steamrow\"\n{\n" + Body(program) + "\"IsBootstrapperPackage\" \"1\"\n}\n"
                + "\"steamchina\"\n{\n\"file\" \"other.zip." + new string('a', 40) + "\"\n\"size\" \"1\"\n}\n\"file\" \"x\"\n\"size\" \"1\"\n}\n}\n"
                + "\"kvsign2\"\n{\n\"win64\" \"00\"\n}\n");
        }

        private static string Body(string entry) => entry[(entry.IndexOf('{') + 1)..entry.LastIndexOf('}')];

        private string Add(string name, byte[] bytes, bool packed)
        {
            string hash = Convert.ToHexString(SHA1.HashData(bytes)).ToLowerInvariant();
            string file = packed ? $"{name}.zip.vz.{hash}_{bytes.Length}" : $"{name}.zip.{hash}";
            _packages[file] = bytes;
            string named = packed ? $"\"file\" \"{name}.zip.{new string('0', 40)}\"\n\"size\" \"{bytes.Length * 2}\"\n\"zipvz\" \"{file}\"\n"
                : $"\"file\" \"{file}\"\n\"size\" \"{bytes.Length}\"\n";
            return $"\"{name}\"\n{{\n{named}}}\n";
        }

        private string Steam => Path.Combine(_folder, "Steam");

        private string Root => Path.Combine(_folder, "download");

        private string Program => Path.Combine(Steam, "steam.exe");

        private sealed class Server : IDisposable
        {
            private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
            private readonly Dictionary<string, byte[]> _files;
            private readonly bool _ranges;
            private readonly int _answers;
            private int _requests;

            public Server(Dictionary<string, byte[]> files, bool ranges, int answers)
            {
                (_files, _ranges, _answers) = (files, ranges, answers);
                _listener.Start();
                _ = Task.Run(async () =>
                {
                    while (true)
                        _ = Answer(await _listener.AcceptTcpClientAsync());
                });
            }

            public string Address => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/";

            private async Task Answer(TcpClient client)
            {
                using TcpClient held = client;
                NetworkStream stream = client.GetStream();
                using StreamReader reader = new(stream, Encoding.ASCII, false, 1024, true);
                string file = (await reader.ReadLineAsync())!.Split(' ')[1][1..];
                if (Interlocked.Increment(ref _requests) > _answers)
                    await Task.Delay(Timeout.Infinite);
                long from = 0;
                long to = _files[file].Length - 1;
                bool part = false;
                while (await reader.ReadLineAsync() is { Length: > 0 } header)
                {
                    if (_ranges && header.StartsWith("Range: bytes=", StringComparison.OrdinalIgnoreCase))
                    {
                        string[] ends = header["Range: bytes=".Length..].Split('-');
                        (from, to, part) = (long.Parse(ends[0]), long.Parse(ends[1]), true);
                    }
                }
                string head = part ? $"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {from}-{to}/{_files[file].Length}\r\n" : "HTTP/1.1 200 OK\r\n";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(head + $"Content-Length: {to - from + 1}\r\nConnection: close\r\n\r\n"));
                await stream.WriteAsync(_files[file].AsMemory((int)from, (int)(to - from + 1)));
            }

            public void Dispose() => _listener.Stop();
        }

        private async Task Download(bool ranges = true, Dictionary<string, byte[]>? served = null, InstallOptions? options = null, int answers = int.MaxValue,
            CancellationToken cancel = default)
        {
            using Server server = new(served ?? _packages, ranges, answers);
            InstallPlan plan = SteamManifests.Reader.Plan(_list);
            string source = Convert.ToHexString(SHA1.HashData(_list));
            InstallJob job = new()
            {
                Plan = plan,
                Manifest = _list,
                Generation = new InstallGeneration(source, "1:install", false, plan.Build, plan.LaunchExe, "", "", "") { BuildKey = source },
                Reader = SteamManifests.Reader,
                Kind = InstallKind.Install,
            };
            using MirroredChunkSource chunks = new("Steam", new[] { server.Address }, new SteamClientFiles.PlainPieces());
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(job, chunks, Root, options ?? new InstallOptions(), cancel));
        }

        private bool Place() => SteamClientFiles.Place(Root, Steam, null, SteamManifests.Reader);

        private void AssertInstalled()
        {
            Assert.Equal(_program, File.ReadAllBytes(Program));
            foreach ((string file, byte[] bytes) in _packages)
                Assert.Equal(bytes, File.ReadAllBytes(Path.Combine(Steam, "package", file)));
            Assert.False(Directory.Exists(Root));
            Assert.Equal(new[] { "package", "steam.exe" }, Directory.EnumerateFileSystemEntries(Steam).Select(Path.GetFileName).Order());
        }

        [Fact]
        public void TheListBecomesPiecesOfWholePackages()
        {
            InstallPlan plan = SteamManifests.Reader.Plan(_list);
            Assert.Equal("1797911173", plan.Build);
            Assert.Equal(_packages.Keys.Order(), plan.Files.ConvertAll(file => file.Path).Order());
            Assert.StartsWith("steam_win64_steamrow.zip.", plan.LaunchExe);
            Assert.Equal(new[] { (0L, Piece), (Piece, Piece), (2L * Piece, 77) }, plan.Chunks.Take(3).Select(chunk => (chunk.Start, chunk.Size)));
            Assert.Equal(plan.Chunks.Count, plan.Chunks.Select(chunk => chunk.Key).Distinct().Count());
            Assert.Equal(_packages.Values.Sum(bytes => (long)bytes.Length), plan.DownloadSize);
            Assert.True(SteamClientFiles.DiskBytes(_list) > 2 * plan.DownloadSize);
        }

        [Theory]
        [InlineData("\"win64\" { \"version\" \"1\" }")]
        [InlineData("\"win64\" { \"version\" \"1\" \"a\" { \"file\" \"../a.zip.0123456789012345678901234567890123456789\" \"size\" \"5\" \"IsBootstrapperPackage\" \"1\" } }")]
        [InlineData("\"win64\" { \"version\" \"1\" \"a\" { \"file\" \"a.zip.0123\" \"size\" \"5\" \"IsBootstrapperPackage\" \"1\" } }")]
        [InlineData("\"win64\" { \"version\" \"1\" \"a\" { \"file\" \"a.zip.0123456789012345678901234567890123456789\" \"size\" \"-5\" \"IsBootstrapperPackage\" \"1\" } }")]
        [InlineData("\"win64\" { \"version\" \"1\"")]
        public void AnotherListIsRefused(string list) =>
            Assert.Throws<StoreException>(() => SteamManifests.Reader.Plan(Encoding.UTF8.GetBytes(list)));

        [Fact]
        public async Task ADownloadIsPlacedWithSteamLast()
        {
            await Download();
            Assert.True(Place());
            AssertInstalled();
            Assert.True(Place());
        }

        [Fact]
        public async Task ADownloadGoesOnWithThePiecesItHas()
        {
            using CancellationTokenSource stop = new();
            InstallOptions one = new() { Downloads = 1, BatchChunks = 1, BatchInterval = TimeSpan.Zero, Progress = (applied, _, _) => { if (applied > 0) stop.Cancel(); } };
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Download(options: one, answers: 2, cancel: stop.Token));
            Assert.False(Place());
            long rest = 0;
            await Download(options: new InstallOptions { Progress = (_, _, downloaded) => rest = downloaded });
            Assert.InRange(rest, 1, _packages.Values.Sum(bytes => (long)bytes.Length) - 1);
            Assert.True(Place());
            AssertInstalled();
        }

        [Fact]
        public async Task WrongBytesInAPieceDoNotInstall()
        {
            Dictionary<string, byte[]> served = new(_packages);
            string big = served.Keys.First(file => file.StartsWith("bins_cef"));
            served[big] = (byte[])served[big].Clone();
            served[big][Piece + 5] ^= 1;
            await Assert.ThrowsAsync<StoreException>(() => Download(served: served));
            Assert.False(Place());
            Assert.False(Directory.Exists(Steam));
        }

        [Fact]
        public async Task AServerWithoutRangesIsRefused() => await Assert.ThrowsAsync<StoreException>(() => Download(ranges: false));

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        public async Task PlacingGoesOnAfterItWasCutOff(int moved)
        {
            await Download();
            Directory.CreateDirectory(Path.Combine(Steam, "package"));
            foreach (string file in _packages.Keys.Order().Take(moved))
                File.Move(Path.Combine(Root, file), Path.Combine(Steam, "package", file));
            File.WriteAllText(Program + ".tmp", "half");
            Assert.True(Place());
            AssertInstalled();
        }

        [Fact]
        public async Task ACanceledDownloadTakesItsPackagesBackFromSteam()
        {
            void Discard() => SteamClientFiles.Discard(Root, Steam, null, SteamManifests.Reader);
            await Download();
            Discard();
            Assert.False(Directory.Exists(Steam));
            string packages = Path.Combine(Steam, "package");
            Directory.CreateDirectory(packages);
            foreach (string file in _packages.Keys.Order().Take(2))
                File.Move(Path.Combine(Root, file), Path.Combine(packages, file));
            File.WriteAllText(Path.Combine(packages, "other"), "not from this download");
            File.WriteAllText(Program + ".tmp", "half");
            using (StoreInstaller.Hold(Root, out _, out _))
                Assert.Throws<StoreException>(Discard);
            Discard();
            Assert.Equal(new[] { Path.Combine(packages, "other") }, Directory.EnumerateFiles(Steam, "*", SearchOption.AllDirectories));
        }

        [Fact]
        public async Task DiscardLeavesSteamThatIsInstalled()
        {
            await Download();
            string package = Path.Combine(Steam, "package", _packages.Keys.First());
            Directory.CreateDirectory(Path.GetDirectoryName(package));
            File.WriteAllText(package, "his");
            File.WriteAllText(Program, "his");
            SteamClientFiles.Discard(Root, Steam, null, SteamManifests.Reader);
            Assert.True(File.Exists(package) && File.Exists(Program));
        }

        [Fact]
        public async Task ADownloadThatAnotherInstallHoldsWaits()
        {
            await Download();
            using (StoreInstaller.Hold(Root, out _, out _))
            {
                Assert.False(Place());
                Directory.CreateDirectory(Steam);
                File.WriteAllText(Program, "his");
                Assert.False(Place());
            }
            Assert.Equal(_packages.Count + 1, Directory.EnumerateFileSystemEntries(Root).Count());
            Assert.True(Place());
            Assert.False(Directory.Exists(Root));
        }

        [Fact]
        public async Task ManyAtOncePlaceItOnce()
        {
            await Download();
            bool[] placed = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
            {
                try
                {
                    return Place();
                }
                catch (IOException)
                {
                    // Windows: another call has the lock file open while this one deletes it.
                    return true;
                }
            })));
            Assert.Contains(true, placed);
            Assert.True(Place());
            AssertInstalled();
        }

        [Fact]
        public async Task ADamagedPackageThatWasMovedStopsIt()
        {
            await Download();
            string file = _packages.Keys.First();
            Directory.CreateDirectory(Path.Combine(Steam, "package"));
            File.Delete(Path.Combine(Root, file));
            File.WriteAllBytes(Path.Combine(Steam, "package", file), new byte[_packages[file].Length]);
            Assert.Throws<StoreException>(() => Place());
            Assert.False(File.Exists(Program));
            Assert.True(Directory.Exists(Root));
        }

        [Fact]
        public async Task AnInstalledSteamIsNotTouched()
        {
            await Download();
            Directory.CreateDirectory(Steam);
            File.WriteAllText(Path.Combine(Steam, "Steam.exe"), "his");
            Assert.True(Place());
            Assert.Equal("his", File.ReadAllText(Path.Combine(Steam, "Steam.exe")));
            Assert.Single(Directory.EnumerateFileSystemEntries(Steam));
            Assert.False(Directory.Exists(Root));
        }

        [Fact]
        public void AnUpdateCostsThePackagesThatSteamDoesNotHold()
        {
            string packages = Path.Combine(Steam, "package");
            Directory.CreateDirectory(packages);
            long all = _packages.Values.Sum(bytes => (long)bytes.Length);
            Assert.Equal(all, SteamClientFiles.UpdateBytes(Steam, _list));
            (string first, byte[] held) = _packages.First();
            File.WriteAllBytes(Path.Combine(packages, first), held);
            Assert.Equal(all - held.Length, SteamClientFiles.UpdateBytes(Steam, _list));
            File.WriteAllBytes(Path.Combine(packages, first), new byte[held.Length - 1]);
            Assert.Equal(all, SteamClientFiles.UpdateBytes(Steam, _list));

            string installed = Path.Combine(packages, "steam_client_win64.manifest");
            File.WriteAllText(installed, Encoding.UTF8.GetString(_list).Replace("1797911173", "1769731672"));
            Assert.Equal(all, SteamClientFiles.UpdateBytes(Steam, _list));
            File.WriteAllBytes(installed, _list);
            Assert.Equal(0, SteamClientFiles.UpdateBytes(Steam, _list));
        }

        [Fact]
        public void AFolderThatHoldsSteamIsNeverADownload()
        {
            Directory.CreateDirectory(Steam);
            File.WriteAllText(Program, "his");
            Assert.Throws<StoreException>(() => SteamClientFiles.Place(Steam, Steam, null, SteamManifests.Reader));
            Assert.Throws<StoreException>(() => SteamClientFiles.Place(_folder, Steam, null, SteamManifests.Reader));
            Assert.True(File.Exists(Program));
        }

        public void Dispose() => Directory.Delete(_folder, true);
    }
}
