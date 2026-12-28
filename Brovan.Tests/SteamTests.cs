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
    }
}
