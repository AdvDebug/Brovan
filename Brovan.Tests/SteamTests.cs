using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Brovan.Stores;
using Xunit;

namespace Brovan.Tests
{
    public sealed class SteamTests
    {
        [Fact]
        public void ProtoFieldsRoundTrip()
        {
            ProtoWriter nested = new ProtoWriter().UInt(1, 7).String(2, "inner");
            byte[] bytes = new ProtoWriter()
                .UInt(1, 300)
                .Int(2, -5)
                .Bool(3, true)
                .Fixed64(4, 0x0110000100000001)
                .String(5, "name")
                .Message(6, nested)
                .Message(6, new ProtoWriter().UInt(1, 8))
                .UInt(1, 301)
                .Written.ToArray();

            ProtoMessage message = ProtoMessage.Parse(bytes);
            Assert.Equal(301ul, message.UInt(1));
            Assert.Equal(-5, message.Int32(2));
            Assert.True(message.Bool(3));
            Assert.Equal(0x0110000100000001ul, message.UInt(4));
            Assert.Equal("name", message.String(5));
            List<ProtoMessage> children = new(message.Messages(6));
            Assert.Equal(2, children.Count);
            Assert.Equal("inner", children[0].String(2));
            Assert.Equal(8ul, children[1].UInt(1));
            Assert.False(message.Has(9));
            Assert.Null(message.String(9));
        }

        [Fact]
        public void ProtoReadsRepeatedNumbersPackedOrNot()
        {
            byte[] plain = new ProtoWriter().UInt(4, 3).UInt(4, 300).Written.ToArray();
            Assert.Equal(new ulong[] { 3, 300 }, ProtoMessage.Parse(plain).UInts(4));
            byte[] packed = new ProtoWriter().Bytes(4, new byte[] { 0x03, 0xAC, 0x02 }).Written.ToArray();
            Assert.Equal(new ulong[] { 3, 300 }, ProtoMessage.Parse(packed).UInts(4));
        }

        [Theory]
        [InlineData(new byte[] { 0x08 })]
        [InlineData(new byte[] { 0x08, 0x80 })]
        [InlineData(new byte[] { 0x12, 0x05, 0x01 })]
        [InlineData(new byte[] { 0x09, 0x01, 0x02 })]
        [InlineData(new byte[] { 0x0B })]
        [InlineData(new byte[] { 0x00, 0x01 })]
        [InlineData(new byte[] { 0x08, 0x80, 0x80, 0x80, 0x80, 0x80,
            0x80, 0x80, 0x80, 0x80, 0x80, 0x01 })]
        public void ProtoRefusesDamagedMessages(byte[] damaged)
        {
            Assert.Throws<InvalidDataException>(() => ProtoMessage.Parse(damaged));
        }

        [Fact]
        public void TextKeyValuesKeepOrderAndNesting()
        {
            KeyValues root = KeyValues.ParseText(Encoding.UTF8.GetBytes(
                "\"appinfo\"\n{\n  // comment\n  \"common\" { \"name\" \"A \\\"quoted\\\" game\" \"type\" \"Game\" }\n" +
                "  \"depots\" { \"20\" { } \"10\" { \"config\" { \"oslist\" \"windows\" } } }\n}\n\0"));
            KeyValues info = root.Node("APPINFO");
            Assert.Equal("A \"quoted\" game", info.Node("common").Text("name"));
            IReadOnlyList<(string Key, object Value)> depots = info.Node("depots").Entries;
            Assert.Equal("20", depots[0].Key);
            Assert.Equal("10", depots[1].Key);
            Assert.Equal("windows", info.Node("depots").Node("10").Node("config").Text("oslist"));
        }

        [Theory]
        [InlineData("\"a\" {")]
        [InlineData("\"a\" \"b\" }")]
        [InlineData("\"a\"")]
        [InlineData("\"a\" \"b")]
        [InlineData("\"a\" }")]
        public void TextKeyValuesRefuseDamage(string text)
        {
            Assert.Throws<InvalidDataException>(() => KeyValues.ParseText(Encoding.UTF8.GetBytes(text)));
        }

        [Fact]
        public void KeyValuesRefuseDeepNesting()
        {
            StringBuilder text = new();
            for (int i = 0; i < 70; i++)
                text.Append("\"k\" { ");
            for (int i = 0; i < 70; i++)
                text.Append("} ");
            Assert.Throws<InvalidDataException>(() => KeyValues.ParseText(Encoding.UTF8.GetBytes(text.ToString())));
        }

        private static byte[] BinaryPackage()
        {
            MemoryStream data = new();
            void Name(byte type, string name)
            {
                data.WriteByte(type);
                data.Write(Encoding.UTF8.GetBytes(name));
                data.WriteByte(0);
            }
            void Int(string name, int value)
            {
                Name(2, name);
                Span<byte> bytes = stackalloc byte[4];
                BinaryPrimitives.WriteInt32LittleEndian(bytes, value);
                data.Write(bytes);
            }
            Name(0, "73321");
            Int("packageid", 73321);
            Name(1, "title");
            data.Write(Encoding.UTF8.GetBytes("Pack"));
            data.WriteByte(0);
            Name(0, "appids");
            Int("0", 1712830);
            Int("1", 480);
            data.WriteByte(8);
            Name(7, "big");
            data.Write(BitConverter.GetBytes(0x1122334455667788ul));
            data.WriteByte(8);
            data.WriteByte(8);
            return data.ToArray();
        }

        [Fact]
        public void BinaryKeyValuesReadPackageInfo()
        {
            KeyValues package = KeyValues.ParseBinary(BinaryPackage()).Node("73321");
            Assert.Equal("73321", package.Text("packageid"));
            Assert.Equal("Pack", package.Text("title"));
            Assert.Equal("1712830", package.Node("appids").Text("0"));
            Assert.Equal("480", package.Node("appids").Text("1"));
            Assert.Equal("1234605616436508552", package.Text("big"));
        }

        [Fact]
        public void BinaryKeyValuesRefuseCutData()
        {
            byte[] whole = BinaryPackage();
            for (int length = 1; length < whole.Length - 2; length++)
            {
                byte[] cut = whole.AsSpan(0, length).ToArray();
                Assert.Throws<InvalidDataException>(() => KeyValues.ParseBinary(cut));
            }
            Assert.Throws<InvalidDataException>(() => KeyValues.ParseBinary(new byte[] { 9, (byte)'a', 0 }));
        }

        [Fact]
        public void FrameCarriesTheProtoFlagAndHeader()
        {
            byte[] header = new ProtoWriter().Fixed64(1, 5).Written.ToArray();
            byte[] frame = SteamConnection.Frame(SteamConnection.EMsg.ClientHello, header, new byte[] { 0x08, 0x01 });
            Assert.Equal(SteamConnection.EMsg.ClientHello | 0x80000000, BinaryPrimitives.ReadUInt32LittleEndian(frame));
            Assert.Equal((uint)header.Length, BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(4)));
            Assert.Equal(5ul, ProtoMessage.Parse(frame.AsMemory(8, header.Length)).UInt(1));
            Assert.Equal(1ul, ProtoMessage.Parse(frame.AsMemory(8 + header.Length)).UInt(1));
        }

        private static byte[] Bundle(params byte[][] frames)
        {
            MemoryStream payload = new();
            foreach (byte[] frame in frames)
            {
                payload.Write(BitConverter.GetBytes((uint)frame.Length));
                payload.Write(frame);
            }
            return payload.ToArray();
        }

        [Fact]
        public void BundlesUnpackPlainAndCompressed()
        {
            byte[] one = SteamConnection.Frame(751, ReadOnlySpan<byte>.Empty, new byte[] { 0x08, 0x01 });
            byte[] two = SteamConnection.Frame(780, ReadOnlySpan<byte>.Empty, ReadOnlySpan<byte>.Empty);
            byte[] plain = Bundle(one, two);
            Assert.Equal(2, SteamConnection.Unbundle(ProtoMessage.Parse(new ProtoWriter().Bytes(2, plain).Written.ToArray())).Count);

            MemoryStream zipped = new();
            using (GZipStream gzip = new(zipped, CompressionMode.Compress, true))
                gzip.Write(plain);
            byte[] message = new ProtoWriter().UInt(1, (ulong)plain.Length).Bytes(2, zipped.ToArray()).Written.ToArray();
            List<ReadOnlyMemory<byte>> frames = SteamConnection.Unbundle(ProtoMessage.Parse(message));
            Assert.Equal(2, frames.Count);
            Assert.Equal(one, frames[0].ToArray());

            byte[] wrongSize = new ProtoWriter().UInt(1, (ulong)plain.Length + 1).Bytes(2, zipped.ToArray()).Written.ToArray();
            Assert.ThrowsAny<IOException>(() => SteamConnection.Unbundle(ProtoMessage.Parse(wrongSize)));
            byte[] shorter = new ProtoWriter().UInt(1, (ulong)plain.Length - 1).Bytes(2, zipped.ToArray()).Written.ToArray();
            Assert.Throws<InvalidDataException>(() => SteamConnection.Unbundle(ProtoMessage.Parse(shorter)));
            byte[] cut = new ProtoWriter().Bytes(2, plain.AsSpan(0, plain.Length - 1)).Written.ToArray();
            Assert.Throws<InvalidDataException>(() => SteamConnection.Unbundle(ProtoMessage.Parse(cut)));
        }

        // Hashes of matrices that match the qrcode library module for module (byte mode, same version and mask).
        [Theory]
        [InlineData("A", 1, 4, "8E0F600C0A22AE3792BD6E5C454180D869E1E59FDBDE7E7DF9F424522BE4FC9C")]
        [InlineData("https://s.team/q/1/2523847659263489562", 3, 2, "DE717B0C5F4EC836FA03250112696FAF238ECE76DDEC106A0F0AB4635B3ADB7D")]
        [InlineData("https://s.team/q/1/12345678901234567890123456789", 4, 0, "78807ECF311B82EC42F40CD00FE476E7DD3FF65E208EBBE7EAFF82AC49B14E8A")]
        [InlineData("https://example.com/a/fairly/long/path/that/needs/a/bigger/version/of/the/code/to/fit/all/of/these/bytes/in/it/0123456789/abcdefghij",
            8, 6, "54ACBFE512C8F29D411D5959D18DFAA2CDE09F859726985653FAE0E69EF9BCDF")]
        public void QrMatchesTheReference(string text, int version, int mask, string sha256)
        {
            QrMatrix matrix = QrCode.Encode(text);
            Assert.Equal(version, matrix.Version);
            Assert.Equal(mask, matrix.Mask);
            StringBuilder bits = new(matrix.Dark.Length);
            foreach (bool dark in matrix.Dark)
                bits.Append(dark ? '1' : '0');
            Assert.Equal(sha256, Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(bits.ToString()))));
        }

        [Fact]
        public void QrHasALongestText()
        {
            Assert.Equal(10, QrCode.Encode(new string('x', 200)).Version);
            Assert.Equal(10, QrCode.Encode(new string('x', 213)).Version);
            Assert.Throws<ArgumentException>(() => QrCode.Encode(new string('x', 214)));
            Assert.True(QrCode.Fits(new string('x', 213)));
            Assert.False(QrCode.Fits(new string('x', 214)));
            Assert.False(QrCode.Fits(new string('é', 107)));
        }

        [Fact]
        public void AtomicWriteKeepsTheOldFileWhenTooLarge()
        {
            string path = Path.Combine(Path.GetTempPath(), "brovan-store-json-" + Guid.NewGuid().ToString("N"), "cache.json");
            try
            {
                Assert.True(StoreJson.WriteAtomic(path, 64, writer => writer.WriteStringValue("small")));
                Assert.False(StoreJson.WriteAtomic(path, 64, writer => writer.WriteStringValue(new string('x', 100))));
                Assert.Equal("\"small\"", File.ReadAllText(path));
                Assert.False(File.Exists(path + ".tmp"));
            }
            finally
            {
                Directory.Delete(Path.GetDirectoryName(path), true);
            }
        }

        private static string Token(string claims) =>
            "e30." + Convert.ToBase64String(Encoding.UTF8.GetBytes(claims)).TrimEnd('=').Replace('+', '-').Replace('/', '_') + ".sig";

        [Fact]
        public void SessionComesFromTheRefreshTokenClaims()
        {
            long expires = DateTimeOffset.UtcNow.AddDays(200).ToUnixTimeSeconds();
            StoreSession session = SteamClient.SessionFrom(Token($"{{\"sub\":\"76561190000000001\",\"exp\":{expires}}}"), "player");
            Assert.Equal("76561190000000001", session.AccountId);
            Assert.Equal("player", session.DisplayName);
            Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(expires), session.RefreshExpires);
            Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(expires).AddDays(-30), session.AccessExpires);
            Assert.Null(session.AccessToken);

            long past = DateTimeOffset.UtcNow.AddDays(-1).ToUnixTimeSeconds();
            StoreException expired = Assert.Throws<StoreException>(() =>
                SteamClient.SessionFrom(Token($"{{\"sub\":\"1\",\"exp\":{past}}}"), "p"));
            Assert.Equal(StoreFailure.SignedOut, expired.Kind);
            Assert.Throws<StoreException>(() => SteamClient.SessionFrom(Token($"{{\"sub\":\"x\",\"exp\":{expires}}}"), "p"));
            Assert.Throws<StoreException>(() => SteamClient.SessionFrom(Token("[]"), "p"));
            Assert.Throws<StoreException>(() => SteamClient.SessionFrom("not.a-token", "p"));
            Assert.Throws<StoreException>(() => SteamClient.SessionFrom("a.!!!.b", "p"));
        }

        [Fact]
        public void SteamRefreshOutsideTheRenewalWindowNeedsNoNetwork()
        {
            StoreSession saved = new()
            {
                AccountId = "76561190000000001",
                DisplayName = "player",
                RefreshToken = "t",
                RefreshExpires = DateTimeOffset.UtcNow.AddDays(100),
            };
            StoreSession restored = new SteamClient().Refresh(saved);
            Assert.Equal(saved.RefreshToken, restored.RefreshToken);
            Assert.Equal(saved.RefreshExpires.AddDays(-30), restored.AccessExpires);
        }

        [Fact]
        public void StoreRequestsNeedOnlyTheAppId()
        {
            string reply = StoreCommands.Execute(
                "{\"op\":\"prepare\",\"store\":\"steam\",\"game\":{\"app\":\"1712830\"},\"record\":\"\",\"dir\":\"x\"}");
            Assert.Contains("\"error\":\"signedOut\"", reply);
            string launch = StoreCommands.Execute(
                "{\"op\":\"launchCached\",\"store\":\"steam\",\"app\":\"1712830\",\"record\":\"\"}");
            Assert.Contains("\"ok\":false", launch);
            string unknown = StoreCommands.Execute("{\"op\":\"steamSignInPoll\",\"store\":\"steam\",\"attempt\":\"00\"}");
            Assert.Contains("no longer running", unknown);
        }

        private static byte[] SteamEncrypt(byte[] key, ReadOnlySpan<byte> clear)
        {
            using Aes aes = Aes.Create();
            aes.Key = key;
            byte[] iv = RandomNumberGenerator.GetBytes(16);
            byte[] body = aes.EncryptCbc(clear, iv, PaddingMode.PKCS7);
            byte[] data = new byte[16 + body.Length];
            aes.EncryptEcb(iv, PaddingMode.None).CopyTo(data, 0);
            body.CopyTo(data, 16);
            return data;
        }

        private static ProtoWriter SteamFile(string name, byte[] content, uint flags = 0, string link = null)
        {
            ProtoWriter file = new ProtoWriter().String(1, name).UInt(2, (ulong)content.Length).UInt(3, flags)
                .Bytes(5, SHA1.HashData(content));
            if (link != null)
                file.String(7, link);
            if (content.Length > 0)
                file.Message(6, new ProtoWriter().Bytes(1, SHA1.HashData(content)).UInt(3, 0).UInt(4, (ulong)content.Length)
                    .UInt(5, (ulong)content.Length + 40));
            return file;
        }

        private static byte[] SteamDepotZip(byte[] key, bool end, uint depot, ulong manifest,
            params (string Name, byte[] Content, uint Flags, string Link)[] files)
        {
            ProtoWriter payload = new();
            foreach ((string name, byte[] content, uint flags, string link) in files)
                payload.Message(1, SteamFile(Convert.ToBase64String(SteamEncrypt(key, Encoding.UTF8.GetBytes(name))), content, flags, link));
            byte[] metadata = new ProtoWriter().UInt(1, depot).UInt(2, manifest).Bool(4, true).Written.ToArray();
            using MemoryStream raw = new();
            foreach ((uint magic, byte[] body) in new[] { (0x71F617D0u, payload.Written.ToArray()), (0x1F4812BEu, metadata) })
            {
                Span<byte> header = stackalloc byte[8];
                BinaryPrimitives.WriteUInt32LittleEndian(header, magic);
                BinaryPrimitives.WriteUInt32LittleEndian(header[4..], (uint)body.Length);
                raw.Write(header);
                raw.Write(body);
            }
            if (end)
                raw.Write(BitConverter.GetBytes(0x32C415ABu));
            using MemoryStream zipped = new();
            using (ZipArchive zip = new(zipped, ZipArchiveMode.Create, true))
            {
                using Stream entry = zip.CreateEntry("z").Open();
                entry.Write(raw.ToArray());
            }
            return zipped.ToArray();
        }

        [Fact]
        public void DepotManifestsDecryptNamesAndSkipFolders()
        {
            byte[] key = RandomNumberGenerator.GetBytes(32);
            byte[] zipped = SteamDepotZip(key, true, 10, 77, ("bin", Array.Empty<byte>(), 0x40, null),
                ("bin\\Game.exe", "MZ game"u8.ToArray(), 0, null), ("Empty.txt", Array.Empty<byte>(), 0, null));
            byte[] payload = SteamManifests.ReadDepot(zipped, key, 10, 77, 1 << 20);
            SteamContainer container = new("5", "bin\\game.exe", "-windowed", "", new() { new SteamDepot(10, 77, payload) });
            InstallPlan plan = SteamManifests.Plan(SteamManifests.Read(SteamManifests.Write(container)));
            Assert.Equal(new[] { "bin/Game.exe", "Empty.txt" }, plan.Files.ConvertAll(file => file.Path));
            Assert.Equal("bin/Game.exe", plan.LaunchExe);
            Assert.Equal("-windowed", plan.LaunchCommand);
            Assert.Equal(SHA1.HashData(Array.Empty<byte>()), plan.Files[1].Sha1);
            Assert.Equal("10/chunk/" + Convert.ToHexStringLower(SHA1.HashData("MZ game"u8)), plan.Chunks[0].Location);

            Assert.Throws<StoreException>(() => SteamManifests.ReadDepot(zipped, key, 10, 78, 1 << 20));
            Assert.Throws<StoreException>(() => SteamManifests.ReadDepot(zipped, key, 11, 77, 1 << 20));
            Assert.Throws<StoreException>(() => SteamManifests.ReadDepot(zipped, RandomNumberGenerator.GetBytes(32), 10, 77, 1 << 20));
            Assert.Throws<StoreException>(() => SteamManifests.ReadDepot(
                SteamDepotZip(key, true, 10, 77, ("Link", Array.Empty<byte>(), 0, "Target")), key, 10, 77, 1 << 20));
            Assert.Throws<StoreException>(() => SteamManifests.ReadDepot(zipped, key, 10, 77, 16));
            Assert.Throws<StoreException>(() => SteamManifests.ReadDepot(
                SteamDepotZip(key, true, 10, 77, ("Folder", Array.Empty<byte>(), 0x40, "Target")), key, 10, 77, 1 << 20));
            Assert.Throws<StoreException>(() => SteamManifests.ReadDepot(
                SteamDepotZip(key, false, 10, 77, ("Game.exe", "MZ"u8.ToArray(), 0, null)), key, 10, 77, 1 << 20));
        }

        [Theory]
        [InlineData("BIN\\Win64\\", "bin/win64")]
        [InlineData(".", ".")]
        [InlineData("", "")]
        [InlineData("..\\other", "")]
        [InlineData("missing", "")]
        public void LaunchFolderIsSpelledAsItsFiles(string steam, string expected)
        {
            byte[] key = RandomNumberGenerator.GetBytes(32);
            byte[] payload = SteamManifests.ReadDepot(SteamDepotZip(key, true, 10, 77, ("bin\\win64\\Game.exe", "MZ"u8.ToArray(), 0, null),
                ("binary.dat", "x"u8.ToArray(), 0, null), ("bin\\win64\\Steam_API64.dll", "MZ api"u8.ToArray(), 0, null)), key, 10, 77, 1 << 20);
            byte[] saved = SteamManifests.Write(new("5", "bin\\win64\\Game.exe", "", steam, new() { new SteamDepot(10, 77, payload) }));
            InstallPlan plan = SteamManifests.Reader.Plan(saved);
            PlanInventory inventory = SteamManifests.Reader.Inventory(saved);
            Assert.Equal((expected, expected), (plan.LaunchDirectory, inventory.LaunchDirectory));
            Assert.True(plan.MayNeedSteam && inventory.MayNeedSteam);
        }

        [Fact]
        public void LaterDepotsOverrideEarlierFilesWhateverTheirCase()
        {
            byte[] key = RandomNumberGenerator.GetBytes(32);
            byte[] first = SteamManifests.ReadDepot(SteamDepotZip(key, true, 1, 100, ("Data\\A.txt", "base"u8.ToArray(), 0, null),
                ("Game.exe", "MZ"u8.ToArray(), 0, null)), key, 1, 100, 1 << 20);
            byte[] second = SteamManifests.ReadDepot(SteamDepotZip(key, true, 2, 200, ("data\\a.TXT", "english"u8.ToArray(), 0, null)),
                key, 2, 200, 1 << 20);
            SteamContainer container = new("9", "Game.exe", "", "", new() { new SteamDepot(1, 100, first), new SteamDepot(2, 200, second) });
            InstallPlan plan = SteamManifests.Reader.Plan(SteamManifests.Write(container));
            Assert.Equal(new[] { "data/a.TXT", "Game.exe" }, plan.Files.ConvertAll(file => file.Path));
            Assert.Equal(2, plan.Chunks.Count);
            Assert.StartsWith("2/chunk/", plan.Chunks[plan.Files[0].Parts[0].Chunk].Location);
            PlanInventory inventory = SteamManifests.Reader.Inventory(SteamManifests.Write(container));
            Assert.Equal(plan.Inventory().Files.ConvertAll(file => file.Path), inventory.Files.ConvertAll(file => file.Path));
            Assert.Equal(plan.Chunks.Count, inventory.ChunkCount);
            Assert.Equal(plan.Inventory().PartCount, inventory.PartCount);
            Assert.Equal(plan.LaunchExe, inventory.LaunchExe);

            string key1 = SteamManifests.BuildKey(container);
            Assert.Equal(key1, SteamManifests.BuildKey(container with { Version = "10" }));
            Assert.NotEqual(key1, SteamManifests.BuildKey(container with { Depots = new() { new SteamDepot(1, 101, first), new SteamDepot(2, 200, second) } }));
            Assert.NotEqual(key1, SteamManifests.BuildKey(container with { Depots = new() { new SteamDepot(2, 200, second), new SteamDepot(1, 100, first) } }));
            Assert.Throws<StoreException>(() => SteamManifests.Reader.Plan(Encoding.ASCII.GetBytes("BSM1\u0008")));
            byte[] cut = SteamManifests.Write(container);
            Assert.Throws<StoreException>(() => SteamManifests.Reader.Plan(cut.AsSpan(0, 10).ToArray()));
            Assert.Throws<StoreException>(() => SteamManifests.Reader.Plan(cut.AsSpan(0, cut.Length - 1).ToArray()));
        }

        private static byte[] SteamChunkFile(byte[] key, string kind, byte[] clear)
        {
            if (kind == "zip")
            {
                using MemoryStream zipped = new();
                using (ZipArchive zip = new(zipped, ZipArchiveMode.Create, true))
                {
                    using Stream entry = zip.CreateEntry("z").Open();
                    entry.Write(clear);
                }
                return SteamEncrypt(key, zipped.ToArray());
            }
            string data = Path.Combine(AppContext.BaseDirectory, "Data", "Stores");
            byte[] frame = kind == "zstd"
                ? File.ReadAllBytes(Path.Combine(data, "zstd-mixed-300000-l9.zst"))
                : File.ReadAllBytes(Path.Combine(data, "lzma-mixed-300000-p6-131.lzma"));
            using MemoryStream file = new();
            Span<byte> size = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(size, clear.Length);
            if (kind == "zstd")
            {
                file.Write("VSZa\0\0\0\0"u8);
                file.Write(frame);
                file.Write("\0\0\0\0"u8);
                file.Write(size);
                file.Write("\0\0\0\0zsv"u8);
            }
            else
            {
                file.Write("VZa\0\0\0\0"u8);
                file.Write(frame);
                file.Write("\0\0\0\0"u8);
                file.Write(size);
                file.Write("zv"u8);
            }
            return SteamEncrypt(key, file.ToArray());
        }

        [Theory]
        [InlineData("zstd")]
        [InlineData("lzma")]
        [InlineData("zip")]
        public void SteamChunksDecryptAndUnpack(string kind)
        {
            byte[] key = RandomNumberGenerator.GetBytes(32);
            byte[] clear = new byte[300000];
            if (kind != "lzma")
                ZstdDecoder.Decode(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Data", "Stores", "zstd-mixed-300000-l9.zst")), clear);
            else
            {
                byte[] lzma = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Data", "Stores", "lzma-mixed-300000-p6-131.lzma"));
                LzmaDecoder.Decode(lzma.AsSpan(0, 5), lzma.AsSpan(5), clear);
            }
            byte[] stored = SteamChunkFile(key, kind, clear);
            string id = Convert.ToHexStringLower(SHA1.HashData(clear));
            PlannedChunk chunk = new(id, SHA1.HashData(clear), clear.Length, "7/chunk/" + id, stored.Length - 16);
            using SteamChunks chunks = new(new Dictionary<uint, Aes> { [7] = SteamCrypto.Create(key) });
            Assert.True(stored.Length <= chunks.StoredLimit(chunk));

            byte[] output = new byte[clear.Length];
            Assert.Equal(clear.Length, chunks.Decode((byte[])stored.Clone(), chunk, output));
            Assert.Equal(clear, output);

            byte[] damaged = (byte[])stored.Clone();
            damaged[^20] ^= 0x40;
            Assert.Throws<StoreException>(() => chunks.Decode(damaged, chunk, output));
            Assert.Throws<StoreException>(() => chunks.Decode((byte[])stored.Clone(), chunk with { Location = "8/chunk/" + id }, output));
            Assert.Throws<StoreException>(() => chunks.Decode((byte[])stored.Clone(), chunk with { Size = clear.Length - 1 }, output));
        }

        private static KeyValues AppInfo(string depots, string launch) => KeyValues.ParseText(Encoding.UTF8.GetBytes(
            "\"appinfo\" { \"config\" { \"launch\" { " + launch + " } } \"depots\" { " + depots
            + " \"branches\" { \"public\" { \"buildid\" \"77\" } } } }")).Node("appinfo");

        private static string Depot(uint id, string config, string extra = "") =>
            $"\"{id}\" {{ \"config\" {{ {config} }} \"manifests\" {{ \"public\" {{ \"gid\" \"{id * 10}\" }} }} {extra} }}";

        private const string Windows = "\"oslist\" \"windows\"";

        [Fact]
        public void SteamSelectsOwnedWindowsDepotsInMountOrderAndTheirLaunchEntry()
        {
            string depots = Depot(10, Windows) + Depot(11, Windows + " \"osarch\" \"64\"") + Depot(12, Windows + " \"osarch\" \"32\"")
                + Depot(13, "\"oslist\" \"macos\"", "\"depotfromapp\" \"999\"") + Depot(14, Windows + " \"language\" \"german\"")
                + Depot(15, Windows, "\"dlcappid\" \"500\"") + Depot(16, Windows, "\"depotfromapp\" \"228980\"")
                + Depot(18, Windows + " \"lowviolence\" \"1\"") + Depot(19, Windows);
            string launch = "\"0\" { \"executable\" \"Game32.exe\" \"config\" { \"oslist\" \"windows\" \"osarch\" \"32\" } }"
                + " \"1\" { \"executable\" \"Beta.exe\" \"config\" { \"oslist\" \"windows\" \"betakey\" \"beta\" } }"
                + " \"2\" { \"executable\" \"Game64.exe\" \"arguments\" \"-x\" \"config\" { \"oslist\" \"windows\" \"osarch\" \"64\" } }";
            HashSet<uint> owned = new() { 10, 11, 12, 14, 15, 16, 18 };

            SteamClient.SteamBuild build = SteamClient.SelectBuild(AppInfo(depots, launch), new HashSet<uint>(), owned);
            Assert.Equal(new uint[] { 10, 11 }, build.Depots.ConvertAll(depot => depot.Depot));
            Assert.Equal(110UL, build.Depots[1].Manifest);
            Assert.Equal(("77", "Game64.exe", "-x"), (build.Version, build.LaunchExe, build.LaunchArguments));

            build = SteamClient.SelectBuild(AppInfo(depots, launch), new HashSet<uint> { 500 }, owned);
            Assert.Equal(new uint[] { 10, 11, 15 }, build.Depots.ConvertAll(depot => depot.Depot));

            Assert.Throws<StoreException>(() => SteamClient.SelectBuild(
                AppInfo(depots + Depot(17, Windows, "\"depotfromapp\" \"999\""), launch), new HashSet<uint>(), owned));
            Assert.Throws<StoreException>(() => SteamClient.SelectBuild(AppInfo(Depot(19, Windows), launch), new HashSet<uint>(), owned));
            Assert.Throws<StoreException>(() => SteamClient.SelectBuild(
                AppInfo(Depot(10, Windows), "\"0\" { \"executable\" \"Mac\" \"config\" { \"oslist\" \"macos\" } }"), new HashSet<uint>(), owned));
        }

        [Fact]
        public void SteamPicksA64BitLaunchEntryWhenTheDepotsNameNoArchitecture()
        {
            string launch = "\"0\" { \"executable\" \"Game.exe\" \"config\" { \"oslist\" \"windows\" \"osarch\" \"64\" } }";
            SteamClient.SteamBuild build = SteamClient.SelectBuild(AppInfo(Depot(10, Windows), launch), new HashSet<uint>(),
                new HashSet<uint> { 10 });
            Assert.Equal("Game.exe", build.LaunchExe);
        }

        [Fact]
        public void SteamTakesItsArchitectureFromDepotsItCanInstall()
        {
            string depots = "\"10\" { \"config\" { \"oslist\" \"windows\" \"osarch\" \"64\" } }" + Depot(11, Windows + " \"osarch\" \"32\"");
            string launch = "\"0\" { \"executable\" \"Game32.exe\" \"config\" { \"oslist\" \"windows\" \"osarch\" \"32\" } }";
            SteamClient.SteamBuild build = SteamClient.SelectBuild(AppInfo(depots, launch), new HashSet<uint>(), new HashSet<uint> { 10, 11 });
            Assert.Equal(new uint[] { 11 }, build.Depots.ConvertAll(depot => depot.Depot));
            Assert.Equal("Game32.exe", build.LaunchExe);

            string both = Depot(10, Windows + " \"osarch\" \"64\"") + Depot(11, Windows + " \"osarch\" \"32\"");
            build = SteamClient.SelectBuild(AppInfo(both, launch), new HashSet<uint>(), new HashSet<uint> { 10, 11 });
            Assert.Equal(new uint[] { 11 }, build.Depots.ConvertAll(depot => depot.Depot));
            Assert.Equal("Game32.exe", build.LaunchExe);

            string withNeutral = Depot(10, Windows + " \"osarch\" \"64\"") + Depot(12, Windows);
            build = SteamClient.SelectBuild(AppInfo(withNeutral, launch), new HashSet<uint>(), new HashSet<uint> { 10, 12 });
            Assert.Equal(new uint[] { 12 }, build.Depots.ConvertAll(depot => depot.Depot));
            Assert.Equal("Game32.exe", build.LaunchExe);
        }
    }
}
