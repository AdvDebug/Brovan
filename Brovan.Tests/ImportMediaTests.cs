using System;
using System.Buffers.Binary;
using System.IO;
using System.Text;
using Brovan.Core.Helpers.WindowsImage;
using Xunit;

namespace Brovan.Tests
{
    public sealed class ImportMediaTests : IDisposable
    {
        private const int HeaderSize = 208;
        private const int BlobEntrySize = 50;

        private readonly string _root = Path.Combine(Path.GetTempPath(), "brovan-import-" + Guid.NewGuid().ToString("N"));

        public ImportMediaTests() => Directory.CreateDirectory(_root);

        public void Dispose() => Directory.Delete(_root, true);

        private static byte[] Wim(int architecture, int build)
        {
            byte[] description = Encoding.Unicode.GetBytes(
                "\uFEFF<WIM><IMAGE INDEX=\"1\"><WINDOWS><ARCH>" + architecture + "</ARCH><VERSION><MAJOR>10</MAJOR><BUILD>" + build +
                "</BUILD></VERSION></WINDOWS></IMAGE></WIM>");
            byte[] metadata = EmptyDirectoryTree();
            int metadataAt = HeaderSize + BlobEntrySize + description.Length;
            byte[] wim = new byte[metadataAt + metadata.Length];

            "MSWIM\0\0\0"u8.CopyTo(wim);
            BinaryPrimitives.WriteInt32LittleEndian(wim.AsSpan(8), HeaderSize);
            BinaryPrimitives.WriteInt32LittleEndian(wim.AsSpan(44), 1);
            WriteResource(wim, 48, HeaderSize, BlobEntrySize);
            WriteResource(wim, 72, HeaderSize + BlobEntrySize, description.Length);
            description.CopyTo(wim, HeaderSize + BlobEntrySize);

            const long metadataFlag = 0x02L << 56;
            WriteResource(wim, HeaderSize, metadataAt, metadata.Length | metadataFlag);
            BinaryPrimitives.WriteInt64LittleEndian(wim.AsSpan(HeaderSize + 16), metadata.Length);
            metadata.CopyTo(wim, metadataAt);
            return wim;
        }

        private static byte[] EmptyDirectoryTree()
        {
            const int securityBytes = 8;
            const int entryBytes = 104;
            byte[] tree = new byte[securityBytes + entryBytes + 8];
            BinaryPrimitives.WriteInt32LittleEndian(tree, securityBytes);
            BinaryPrimitives.WriteInt64LittleEndian(tree.AsSpan(securityBytes), entryBytes);
            BinaryPrimitives.WriteInt32LittleEndian(tree.AsSpan(securityBytes + 8), 0x10);
            BinaryPrimitives.WriteInt64LittleEndian(tree.AsSpan(securityBytes + 16), securityBytes + entryBytes);
            return tree;
        }

        private static void WriteResource(byte[] wim, int at, long offset, long size)
        {
            BinaryPrimitives.WriteInt64LittleEndian(wim.AsSpan(at), size);
            BinaryPrimitives.WriteInt64LittleEndian(wim.AsSpan(at + 8), offset);
            BinaryPrimitives.WriteInt64LittleEndian(wim.AsSpan(at + 16), size);
        }

        [Theory]
        [InlineData(12, 26100)]
        [InlineData(0, 26100)]
        [InlineData(9, 19045)]
        public void WindowsThatIsNotServedLeavesTheInstalledFilesAlone(int architecture, int build)
            => AssertRefused<NotSupportedException>(architecture, build);

        [Fact]
        public void AnEditionWithoutWindowsLeavesTheInstalledFilesAlone()
            => AssertRefused<FileNotFoundException>(9, 26100);

        private void AssertRefused<T>(int architecture, int build) where T : Exception
        {
            string media = Path.Combine(_root, "install.wim");
            File.WriteAllBytes(media, Wim(architecture, build));

            string stamp = Path.Combine(_root, "SystemRoot", "layout");
            Directory.CreateDirectory(Path.GetDirectoryName(stamp));
            File.WriteAllText(stamp, "4");

            using FileImageDataSource source = new FileImageDataSource(media);
            Assert.Throws<T>(() => WindowsImageImporter.Import(source, _root, 1, _ => { }));
            Assert.True(File.Exists(stamp));
        }
    }
}
