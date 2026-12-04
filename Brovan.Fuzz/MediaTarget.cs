using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Helpers.WindowsImage;

namespace Brovan.Fuzz;

// The install media that --install-windows reads. The first byte picks a UDF volume, a WIM or ESD file, or one
// compressed chunk.
internal static class MediaTarget
{
    private const int SectorSize = 2048;
    private const int MaxEntries = 512;
    private const int MaxDepth = 8;
    private const int MaxImages = 2;
    private const int DrainBytes = 64 << 10;

    private static readonly byte[] Drained = new byte[DrainBytes];
    private static readonly Dictionary<(WimCompression, int), WimDecompressor> Decompressors = new();
    private static readonly Dictionary<int, byte[]> Outputs = new();

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
            return;

        byte mode = data[0];
        byte[] body = data[1..].ToArray();
        try
        {
            switch (mode % 3)
            {
                case 0:
                    Iso(new WrappedImageDataSource(body));
                    break;
                case 1:
                    Wim(new MemoryImageDataSource(body));
                    break;
                default:
                    Chunk(mode, body);
                    break;
            }
        }
        catch (Exception e) when (Rejects(e))
        {
        }
    }

    private static bool Rejects(Exception e) =>
        Oracle.Rejects(e) || e is InvalidDataException or NotSupportedException or EndOfStreamException;

    private static void Iso(ImageDataSource source)
    {
        IsoReader iso = IsoReader.Open(source);
        foreach (string path in new[] { "sources/install.wim", "sources/install.esd" })
        {
            if (iso.TryOpenFile(path, out ImageDataSource file))
            {
                using (file)
                    Wim(file);
            }
        }
    }

    private static void Wim(ImageDataSource source)
    {
        using WimReader reader = new(source);
        int images = Math.Min(reader.ImageCount, MaxImages);
        int budget = MaxEntries;
        for (int index = 1; index <= images; index++)
        {
            using WimImage image = reader.OpenImage(index);
            if (image.TryFindFile("Windows\\System32\\ntdll.dll", out WimDirectoryEntry found) && image.TryOpenFile(found, out ImageDataSource file))
            {
                using (file)
                    Drain(file);
            }

            Walk(image, image.RootOffset, 0, ref budget);
        }
    }

    private static void Walk(WimImage image, long directory, int depth, ref int budget)
    {
        List<WimDirectoryEntry> entries = new();
        image.ListDirectory(directory, entries);
        foreach (WimDirectoryEntry entry in entries)
        {
            if (--budget < 0)
                return;

            if (entry.IsDirectory)
            {
                if (depth < MaxDepth)
                    Walk(image, entry.SubdirectoryOffset, depth + 1, ref budget);
            }
            else if (image.TryOpenFile(entry, out ImageDataSource file))
            {
                using (file)
                    Drain(file);
            }
        }
    }

    // Reads the start of a file and its last sector, which reach the first and the last chunk of a compressed resource.
    private static void Drain(ImageDataSource file)
    {
        long length = file.Length;
        int head = (int)Math.Min(length, DrainBytes);
        if (head > 0)
            file.ReadExact(0, Drained.AsSpan(0, head));

        long tail = Math.Max(head, length - SectorSize);
        if (tail < length)
            file.ReadExact(tail, Drained.AsSpan(0, (int)(length - tail)));
    }

    private static void Chunk(byte mode, byte[] body)
    {
        WimCompression compression = (WimCompression)(1 + mode / 3 % 3);
        int chunkSize = 32768 << (mode / 9 % 4);
        if (!Decompressors.TryGetValue((compression, chunkSize), out WimDecompressor? decompressor))
            Decompressors[(compression, chunkSize)] = decompressor = new WimDecompressor(compression, chunkSize);
        if (!Outputs.TryGetValue(chunkSize, out byte[]? output))
            Outputs[chunkSize] = output = new byte[chunkSize];

        // The importer decodes a chunk into exactly its uncompressed length, and the last chunk is shorter.
        int length = body.Length >= 2 ? (int)(1 + (long)BinaryPrimitives.ReadUInt16LittleEndian(body) * chunkSize / 65536) : chunkSize;
        decompressor.Decompress(body.AsSpan(Math.Min(2, body.Length)), output.AsSpan(0, Math.Min(length, chunkSize)));
    }

    public static string Dictionary()
    {
        StringBuilder sb = new();
        foreach (string token in Tokens)
            sb.AppendLine($"\"{token}\"");
        return sb.ToString();
    }

    private static readonly string[] Tokens =
    {
        "MSWIM\\x00\\x00\\x00", "NSR02", "NSR03", "BEA01", "TEA01", "CD001",
        "\\x02\\x00", "\\x05\\x00", "\\x06\\x00", "\\x08\\x00", "\\x00\\x01", "\\x01\\x01", "\\x02\\x01", "\\x05\\x01", "\\x0a\\x01",
        "\\x08sources", "\\x08install.wim", "\\x08install.esd",
        "W\\x00i\\x00n\\x00d\\x00o\\x00w\\x00s\\x00", "S\\x00y\\x00s\\x00t\\x00e\\x00m\\x003\\x002\\x00",
        "n\\x00t\\x00d\\x00l\\x00l\\x00.\\x00d\\x00l\\x00l\\x00",
        "\\x00\\x00\\x02\\x00", "\\x00\\x00\\x04\\x00", "\\x00\\x00\\x08\\x00", "\\x00\\x80\\x00\\x00",
        "\\x00\\x00\\x00\\x00\\x01\\x00\\x00\\x00",
    };

    public static IEnumerable<byte[]> Seeds()
    {
        byte[] plain = MediaSeeds.Wim(0, 0);
        yield return Prefixed(1, plain);
        yield return Prefixed(0, MediaSeeds.Iso(plain));

        // Compressed WIMs whose content resource holds a chunk table and junk, so the chunk decoding starts.
        foreach (uint algorithm in new[] { 0x00020000u, 0x00040000u, 0x00080000u })
            yield return Prefixed(1, MediaSeeds.Wim(0x00000002 | algorithm, 0x04));

        // Each algorithm and chunk size in the raw chunk mode, with a short and a full output length.
        for (int choice = 0; choice < 12; choice++)
        {
            byte mode = (byte)(2 + 3 * choice);
            yield return new byte[] { mode, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
            yield return new byte[] { mode, 0xFF, 0xFF, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x01, 0x02, 0x03, 0x04 };
        }
    }

    private static byte[] Prefixed(byte mode, byte[] body)
    {
        byte[] input = new byte[body.Length + 1];
        input[0] = mode;
        body.CopyTo(input, 1);
        return input;
    }
}

// A UDF volume needs its anchor at sector 256, far past the input size cap. Reads repeat the input every 32 sectors,
// with the bytes past its end read as zero, so sector 256 is input sector 0 and every other sector has a home.
internal sealed class WrappedImageDataSource : ImageDataSource
{
    private const int Period = 32 * 2048;
    private const long VirtualLength = 8L << 20;

    private readonly byte[] _data;

    public WrappedImageDataSource(byte[] data) => _data = data;

    public override long Length => VirtualLength;

    public override int Read(long offset, Span<byte> buffer)
    {
        if (offset < 0 || offset >= VirtualLength)
            return 0;

        int count = (int)Math.Min(buffer.Length, VirtualLength - offset);
        int done = 0;
        while (done < count)
        {
            int position = (int)((offset + done) % Period);
            int run = Math.Min(count - done, Period - position);
            Span<byte> target = buffer.Slice(done, run);
            int present = Math.Clamp(_data.Length - position, 0, run);
            _data.AsSpan(position, present).CopyTo(target);
            target.Slice(present).Clear();
            done += run;
        }

        return count;
    }
}

internal static class MediaSeeds
{
    private const int HeaderSize = 208;
    private const int BlobEntrySize = 50;
    private const int DentryFixedSize = 102;
    private const int SectorSize = 2048;

    private static readonly byte[] ContentHash = Enumerable.Repeat((byte)0x11, 20).ToArray();
    private static readonly byte[] MetadataHash = Enumerable.Repeat((byte)0x22, 20).ToArray();

    // A one-image WIM that holds Windows\System32\ntdll.dll. The header flags pick the compression, and the content
    // resource takes the given resource flags.
    public static byte[] Wim(uint headerFlags, byte contentFlags)
    {
        byte[] content = Encoding.ASCII.GetBytes("MZ Brovan media fuzz seed. This stands in for a system file.\n");
        if ((contentFlags & 0x04) != 0)
        {
            // One chunk, so no chunk table entries. The bytes are not a valid stream for any algorithm.
            content = Enumerable.Range(0, 96).Select(i => (byte)(i * 37 + 11)).ToArray();
        }

        byte[] metadata = Metadata();
        long contentOffset = HeaderSize;
        long metadataOffset = contentOffset + content.Length;
        long tableOffset = metadataOffset + metadata.Length;

        byte[] table = new byte[2 * BlobEntrySize];
        ResourceHeader(table.AsSpan(0), metadata.Length, 0x02, metadataOffset, metadata.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(table.AsSpan(24), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(26), 1);
        MetadataHash.CopyTo(table, 30);

        long uncompressed = (contentFlags & 0x04) != 0 ? 4096 : content.Length;
        ResourceHeader(table.AsSpan(BlobEntrySize), content.Length, contentFlags, contentOffset, uncompressed);
        BinaryPrimitives.WriteUInt16LittleEndian(table.AsSpan(BlobEntrySize + 24), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(BlobEntrySize + 26), 1);
        ContentHash.CopyTo(table, BlobEntrySize + 30);

        byte[] header = new byte[HeaderSize];
        "MSWIM\0\0\0"u8.CopyTo(header);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(8), HeaderSize);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(12), 0x10D00);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(16), headerFlags);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(20), headerFlags == 0 ? 0u : 32768u);
        BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(40), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(42), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(44), 1);
        ResourceHeader(header.AsSpan(48), table.Length, 0, tableOffset, table.Length);

        return header.Concat(content).Concat(metadata).Concat(table).ToArray();
    }

    private static void ResourceHeader(Span<byte> at, long size, byte flags, long offset, long uncompressed)
    {
        for (int i = 0; i < 7; i++)
            at[i] = (byte)(size >> (i * 8));
        at[7] = flags;
        BinaryPrimitives.WriteInt64LittleEndian(at.Slice(8), offset);
        BinaryPrimitives.WriteInt64LittleEndian(at.Slice(16), uncompressed);
    }

    // Security data with no descriptors, then the root and a chain of one entry per directory, each list ending in
    // an empty entry.
    private static byte[] Metadata()
    {
        List<byte> m = new();
        m.AddRange(new byte[] { 8, 0, 0, 0, 0, 0, 0, 0 });

        string[] names = { "", "Windows", "System32", "ntdll.dll" };
        long[] offsets = new long[names.Length];
        long cursor = 8;
        for (int i = 0; i < names.Length; i++)
        {
            offsets[i] = cursor;
            cursor += Align8(DentryLength(names[i])) + 8;
        }

        for (int i = 0; i < names.Length; i++)
        {
            bool directory = i < names.Length - 1;
            byte[] dentry = Dentry(names[i], directory ? 0x10u : 0x20u, directory ? offsets[i + 1] : 0, directory ? null : ContentHash);
            m.AddRange(dentry);
            m.AddRange(new byte[8]);
        }

        return m.ToArray();
    }

    private static int DentryLength(string name) => DentryFixedSize + (name.Length == 0 ? 0 : name.Length * 2 + 2);

    private static int Align8(int value) => (value + 7) & ~7;

    private static byte[] Dentry(string name, uint attributes, long subdirectory, byte[]? hash)
    {
        int length = DentryLength(name);
        byte[] d = new byte[Align8(length)];
        BinaryPrimitives.WriteInt64LittleEndian(d, length);
        BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(8), attributes);
        BinaryPrimitives.WriteInt32LittleEndian(d.AsSpan(12), -1);
        BinaryPrimitives.WriteInt64LittleEndian(d.AsSpan(16), subdirectory);
        hash?.CopyTo(d, 64);
        BinaryPrimitives.WriteUInt16LittleEndian(d.AsSpan(100), (ushort)(name.Length * 2));
        Encoding.Unicode.GetBytes(name).CopyTo(d, DentryFixedSize);
        return d;
    }

    // A UDF volume laid out for WrappedImageDataSource. Sector 0 is the anchor that the reader finds at sector 256,
    // sectors 1 to 3 the volume descriptors, sector 16 the NSR03 recognition entry, and the partition starts at sector 4.
    public static byte[] Iso(byte[] wim)
    {
        const int PartitionStart = 4;
        const int DataBlock = 13;
        byte[] iso = new byte[(PartitionStart + DataBlock) * SectorSize + wim.Length];
        if (iso.Length < 17 * SectorSize)
            Array.Resize(ref iso, 17 * SectorSize);

        Span<byte> Sector(int index) => iso.AsSpan(index * SectorSize, SectorSize);
        Span<byte> Block(int index) => Sector(PartitionStart + index);

        Tag(Sector(0), 2);
        BinaryPrimitives.WriteUInt32LittleEndian(Sector(0).Slice(16), 3 * SectorSize);
        BinaryPrimitives.WriteUInt32LittleEndian(Sector(0).Slice(20), 1);

        Tag(Sector(1), 5);
        BinaryPrimitives.WriteUInt32LittleEndian(Sector(1).Slice(188), PartitionStart);
        Tag(Sector(2), 6);
        BinaryPrimitives.WriteUInt32LittleEndian(Sector(2).Slice(212), SectorSize);
        LongAddress(Sector(2).Slice(248), SectorSize, 0);
        Tag(Sector(3), 8);

        "NSR03"u8.CopyTo(Sector(16).Slice(1));

        Tag(Block(0), 256);
        LongAddress(Block(0).Slice(400), SectorSize, 1);

        int rootLength = Identifier(Block(2), "sources", 0x02, 3);
        FileEntry(Block(1), rootLength, 2);
        int sourcesLength = Identifier(Block(4), "install.wim", 0x00, 5);
        FileEntry(Block(3), sourcesLength, 4);
        FileEntry(Block(5), wim.Length, DataBlock);
        wim.CopyTo(iso, (PartitionStart + DataBlock) * SectorSize);

        return iso;
    }

    private static void Tag(Span<byte> sector, ushort tag) => BinaryPrimitives.WriteUInt16LittleEndian(sector, tag);

    private static void LongAddress(Span<byte> at, uint length, uint block)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(at, length);
        BinaryPrimitives.WriteUInt32LittleEndian(at.Slice(4), block);
        BinaryPrimitives.WriteUInt16LittleEndian(at.Slice(8), 0);
    }

    private static void FileEntry(Span<byte> block, int length, uint dataBlock)
    {
        Tag(block, 261);
        BinaryPrimitives.WriteUInt64LittleEndian(block.Slice(56), (ulong)length);
        BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(168), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(172), 8);
        BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(176), (uint)length);
        BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(180), dataBlock);
    }

    // One file identifier descriptor with an 8-bit name, padded to four bytes. Returns its length.
    private static int Identifier(Span<byte> at, string name, byte characteristics, uint entryBlock)
    {
        Tag(at, 257);
        at[18] = characteristics;
        at[19] = (byte)(name.Length + 1);
        LongAddress(at.Slice(20), SectorSize, entryBlock);
        BinaryPrimitives.WriteUInt16LittleEndian(at.Slice(36), 0);
        at[38] = 8;
        Encoding.ASCII.GetBytes(name).CopyTo(at.Slice(39));
        return (38 + name.Length + 1 + 3) & ~3;
    }
}
