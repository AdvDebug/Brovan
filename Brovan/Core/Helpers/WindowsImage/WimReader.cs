using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Xml;
using Brovan.Core.Emulation.OS.Windows;

namespace Brovan.Core.Helpers.WindowsImage
{
    internal readonly struct Sha1Hash : IEquatable<Sha1Hash>
    {
        private readonly ulong Low;
        private readonly ulong High;
        private readonly uint Tail;

        public Sha1Hash(ReadOnlySpan<byte> Bytes)
        {
            Low = BinaryPrimitives.ReadUInt64LittleEndian(Bytes);
            High = BinaryPrimitives.ReadUInt64LittleEndian(Bytes.Slice(8));
            Tail = BinaryPrimitives.ReadUInt32LittleEndian(Bytes.Slice(16));
        }

        public bool IsZero => Low == 0 && High == 0 && Tail == 0;

        public bool Equals(Sha1Hash Other)
        {
            return Low == Other.Low && High == Other.High && Tail == Other.Tail;
        }

        public override bool Equals(object? Other)
        {
            return Other is Sha1Hash Hash && Equals(Hash);
        }

        public override int GetHashCode()
        {
            return HashCode.Combine(Low, High, Tail);
        }
    }

    internal enum WimCompression
    {
        None = 0,
        Xpress = 1,
        Lzx = 2,
        Lzms = 3,
    }

    internal sealed class WimResource
    {
        public long Offset;
        public long CompressedSize;
        public long UncompressedSize;
        public byte Flags;
        public WimCompression Compression;
        public int ChunkSize;

        public bool IsCompressed => (Flags & 0x04) != 0;
        public bool IsSolid => (Flags & 0x10) != 0;
    }

    internal sealed class WimBlob
    {
        public Sha1Hash Hash;
        public WimResource Resource = null!;
        public long OffsetInResource;
        public long Size;
        public bool IsMetadata;
    }

    /// <summary>
    /// Reads the resource layout of a WIM or ESD. Every read goes through <see cref="ImageDataSource"/>, so an image
    /// inside an ISO is read in place.
    /// </summary>
    internal sealed class WimReader : IDisposable
    {
        private const int HeaderSize = 208;
        private const int BlobEntrySize = 50;
        private const int BlobEntriesPerRead = 1024;
        private const long SolidResourceMagic = 0x100000000L;

        // wimgapi writes solid resources in 64 MB chunks, its largest.
        private const int MaxChunkSize = 64 << 20;
        private const int MaxDescriptionBytes = 4 << 20;

        private readonly ImageDataSource Source;
        private readonly bool OwnsSource;
        private readonly WimResource Description;
        private readonly Dictionary<Sha1Hash, WimBlob> BlobsByHash = new Dictionary<Sha1Hash, WimBlob>();
        private readonly List<WimBlob> MetadataBlobs = new List<WimBlob>();
        private readonly Dictionary<WimResource, WimResourceSource> DecodedResources = new Dictionary<WimResource, WimResourceSource>();
        private readonly List<WimDecompressor> IdleDecompressors = new List<WimDecompressor>();

        public WimCompression Compression { get; private set; }
        public int ChunkSize { get; private set; }
        public int ImageCount { get; private set; }

        public WimReader(ImageDataSource Source, bool OwnsSource = false)
        {
            this.Source = Source;
            this.OwnsSource = OwnsSource;

            Span<byte> Header = stackalloc byte[HeaderSize];
            Source.ReadExact(0, Header);

            if (!Header.Slice(0, 8).SequenceEqual("MSWIM\0\0\0"u8))
                throw new InvalidDataException("The image does not start with a WIM signature.");

            uint Flags = BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(16));
            ChunkSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(20));
            ImageCount = (int)BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(44));

            if ((Flags & 0x00000002) == 0)
                Compression = WimCompression.None;
            else if ((Flags & 0x00020000) != 0)
                Compression = WimCompression.Xpress;
            else if ((Flags & 0x00040000) != 0)
                Compression = WimCompression.Lzx;
            else if ((Flags & 0x00080000) != 0)
                Compression = WimCompression.Lzms;
            else
                throw new InvalidDataException($"The WIM declares compression but no known algorithm (flags 0x{Flags:X8}).");

            if (ChunkSize == 0)
                ChunkSize = 32768;
            else if ((uint)ChunkSize > MaxChunkSize)
                throw new InvalidDataException($"The WIM declares a chunk size of {(uint)ChunkSize}.");

            ushort TotalParts = BinaryPrimitives.ReadUInt16LittleEndian(Header.Slice(42));
            if (TotalParts > 1)
                throw new NotSupportedException("Split WIM images are not supported; supply the single file media instead.");

            WimResource BlobTable = ReadResourceHeader(Header.Slice(48));
            Description = ReadResourceHeader(Header.Slice(72));
            ReadBlobTable(BlobTable);
        }

        private WimResource ReadResourceHeader(ReadOnlySpan<byte> Raw)
        {
            long Size = 0;
            for (int i = 0; i < 7; i++)
                Size |= (long)Raw[i] << (i * 8);

            return new WimResource
            {
                CompressedSize = Size,
                Flags = Raw[7],
                Offset = (long)BinaryPrimitives.ReadUInt64LittleEndian(Raw.Slice(8)),
                UncompressedSize = (long)BinaryPrimitives.ReadUInt64LittleEndian(Raw.Slice(16)),
                Compression = Compression,
                ChunkSize = ChunkSize,
            };
        }

        private void ReadBlobTable(WimResource Table)
        {
            if (Table.UncompressedSize <= 0 || Table.UncompressedSize > int.MaxValue)
                throw new InvalidDataException($"The blob table declares an unusable size of {Table.UncompressedSize} bytes.");

            int Count = (int)(Table.UncompressedSize / BlobEntrySize);
            byte[] Buffer = ArrayPool<byte>.Shared.Rent(BlobEntriesPerRead * BlobEntrySize);

            try
            {
                using ImageDataSource Reader = OpenResource(Table);

                List<WimResource> SolidResources = new List<WimResource>();
                List<WimBlob> SolidBlobs = new List<WimBlob>();

                for (int i = 0; i < Count; i++)
                {
                    int Slot = i % BlobEntriesPerRead;
                    if (Slot == 0)
                        Reader.ReadExact((long)i * BlobEntrySize, Buffer.AsSpan(0, Math.Min(BlobEntriesPerRead, Count - i) * BlobEntrySize));

                    ReadOnlySpan<byte> Entry = Buffer.AsSpan(Slot * BlobEntrySize, BlobEntrySize);
                    WimResource Resource = ReadResourceHeader(Entry);
                    Sha1Hash Hash = new Sha1Hash(Entry.Slice(30, 20));

                    if (Resource.IsSolid)
                    {
                        // Within a solid run the resource headers and the blobs they hold are interleaved, so both
                        // are collected and only paired up once the run ends.
                        if (Resource.UncompressedSize == SolidResourceMagic)
                        {
                            SolidResources.Add(ReadSolidResourceHeader(Resource));
                            continue;
                        }

                        SolidBlobs.Add(new WimBlob
                        {
                            Hash = Hash,
                            OffsetInResource = Resource.Offset,
                            Size = Resource.CompressedSize,
                        });

                        continue;
                    }

                    ResolveSolidGroup(SolidResources, SolidBlobs);

                    WimBlob Blob = new WimBlob
                    {
                        Hash = Hash,
                        Resource = Resource,
                        OffsetInResource = 0,
                        Size = Resource.UncompressedSize,
                        IsMetadata = (Resource.Flags & 0x02) != 0,
                    };

                    if (Blob.IsMetadata)
                        MetadataBlobs.Add(Blob);
                    else
                        AddBlob(Blob);
                }

                ResolveSolidGroup(SolidResources, SolidBlobs);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Buffer);
            }
        }

        /// <summary>
        /// Assigns the blobs of one solid run to the resources of that run. Blob offsets address the run's resources
        /// as if their uncompressed contents were concatenated in the order the headers appear.
        /// </summary>
        private void ResolveSolidGroup(List<WimResource> Resources, List<WimBlob> Blobs)
        {
            if (Blobs.Count != 0 && Resources.Count == 0)
                throw new InvalidDataException("A solid run declares packed blobs but no solid resource.");

            for (int i = 0; i < Blobs.Count; i++)
            {
                WimBlob Blob = Blobs[i];
                long Offset = Blob.OffsetInResource;
                WimResource? Container = null;

                for (int s = 0; s < Resources.Count; s++)
                {
                    if (Offset < Resources[s].UncompressedSize)
                    {
                        Container = Resources[s];
                        break;
                    }

                    Offset -= Resources[s].UncompressedSize;
                }

                if (Container == null)
                    throw new InvalidDataException($"A packed blob at offset {Blob.OffsetInResource} falls outside every solid resource of its run.");

                Blob.Resource = Container;
                Blob.OffsetInResource = Offset;
                AddBlob(Blob);
            }

            Resources.Clear();
            Blobs.Clear();
        }

        private void AddBlob(WimBlob Blob)
        {
            if (!Blob.Hash.IsZero)
                BlobsByHash.TryAdd(Blob.Hash, Blob);
        }

        private WimResource ReadSolidResourceHeader(WimResource Resource)
        {
            Span<byte> Header = stackalloc byte[16];
            Source.ReadExact(Resource.Offset, Header);

            Resource.UncompressedSize = (long)BinaryPrimitives.ReadUInt64LittleEndian(Header);
            Resource.ChunkSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(8));
            Resource.Compression = (WimCompression)BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(12));

            if (Resource.ChunkSize <= 0 || Resource.ChunkSize > MaxChunkSize)
                throw new InvalidDataException($"A solid resource declares a chunk size of {(uint)Resource.ChunkSize}.");

            return Resource;
        }

        public WimBlob? FindBlob(Sha1Hash Hash)
        {
            return BlobsByHash.TryGetValue(Hash, out WimBlob? Blob) ? Blob : null;
        }

        /// <summary>
        /// Opens one blob. The decoder for a compressed resource is kept alive across blobs: a solid resource holds
        /// thousands of files in one chunk stream, so discarding its chunk cache between files would re-decode the
        /// same chunks over and over.
        /// </summary>
        public ImageDataSource OpenBlob(WimBlob Blob)
        {
            WimResource Resource = Blob.Resource;

            if (!Resource.IsCompressed && !Resource.IsSolid)
                return new WindowImageDataSource(Source, Resource.Offset + Blob.OffsetInResource, Blob.Size);

            if (!DecodedResources.TryGetValue(Resource, out WimResourceSource? Decoded))
            {
                Decoded = new WimResourceSource(this, Source, Resource);
                DecodedResources[Resource] = Decoded;
            }

            return new WindowImageDataSource(Decoded, Blob.OffsetInResource, Blob.Size);
        }

        public WimBlob? FindBlob(in WimDirectoryEntry Entry)
        {
            return FindBlob(Entry.Hash);
        }

        public bool TryReadPlatform(int ImageIndex, out int Architecture, out int Build)
        {
            Architecture = -1;
            Build = 0;

            if (Description.UncompressedSize <= 0 || Description.UncompressedSize > MaxDescriptionBytes)
                return false;

            byte[] Text = new byte[(int)Description.UncompressedSize];
            using (ImageDataSource Contents = OpenResource(Description))
                Contents.ReadExact(0, Text);

            string Index = ImageIndex.ToString(CultureInfo.InvariantCulture);

            try
            {
                using XmlReader Reader = WinSxS.CreateManifestReader(Text);
                while (Reader.ReadToFollowing("IMAGE"))
                {
                    if (Reader.GetAttribute("INDEX") != Index)
                        continue;

                    using XmlReader Image = Reader.ReadSubtree();
                    while (Image.Read())
                    {
                        if (Image.NodeType != XmlNodeType.Element || Image.Name is not ("ARCH" or "BUILD"))
                            continue;

                        bool IsBuild = Image.Name == "BUILD";
                        if (!Image.Read() || !int.TryParse(Image.Value, NumberStyles.None, CultureInfo.InvariantCulture, out int Value))
                            continue;

                        if (IsBuild)
                            Build = Value;
                        else
                            Architecture = Value;
                    }

                    return Architecture >= 0;
                }
            }
            catch (XmlException)
            {
            }

            return false;
        }

        /// <summary>
        /// Opens one resource with a decoder of its own. Unlike <see cref="OpenBlob"/>, safe to call from several threads.
        /// </summary>
        public ImageDataSource OpenResource(WimResource Resource)
        {
            if (!Resource.IsCompressed && !Resource.IsSolid)
                return new WindowImageDataSource(Source, Resource.Offset, Resource.UncompressedSize);

            return new WimResourceSource(this, Source, Resource);
        }

        /// <summary>
        /// Decompressors carry large tables and a compressed input buffer that grows to the chunk size, so they are
        /// reused across resources. Safe to call from several threads.
        /// </summary>
        public WimDecompressor RentDecompressor(WimResource Resource)
        {
            lock (IdleDecompressors)
            {
                for (int i = IdleDecompressors.Count - 1; i >= 0; i--)
                {
                    WimDecompressor Idle = IdleDecompressors[i];

                    if (Idle.Compression == Resource.Compression && Idle.ChunkSize == Resource.ChunkSize)
                    {
                        IdleDecompressors.RemoveAt(i);
                        return Idle;
                    }
                }
            }

            return new WimDecompressor(Resource.Compression, Resource.ChunkSize);
        }

        public void ReturnDecompressor(WimDecompressor Decompressor)
        {
            lock (IdleDecompressors)
                IdleDecompressors.Add(Decompressor);
        }

        public WimImage OpenImage(int Index)
        {
            if (Index < 1 || Index > MetadataBlobs.Count)
                throw new ArgumentOutOfRangeException(nameof(Index), $"The image has {MetadataBlobs.Count} metadata resources; {Index} was requested.");

            return new WimImage(this, OpenBlob(MetadataBlobs[Index - 1]));
        }

        public void Dispose()
        {
            foreach (WimResourceSource Decoded in DecodedResources.Values)
                Decoded.Dispose();

            DecodedResources.Clear();

            if (OwnsSource)
                Source.Dispose();
        }
    }

    /// <summary>
    /// Decompresses a WIM resource chunk by chunk on demand. Only the chunks a caller actually touches are decoded,
    /// which keeps a multi gigabyte solid resource usable without ever materializing it.
    /// </summary>
    internal sealed class WimResourceSource : ImageDataSource
    {
        /// <summary>
        /// Memory that decoded chunks may occupy at once, in a chunk cache or across chunks decoded in parallel.
        /// Solid chunks are tens of megabytes, so this is what decides how many of them can be held at once; it is
        /// derived from the machine so a phone does not try to hold the same working set as a desktop.
        /// </summary>
        public static readonly long DecodeBudget = Math.Clamp(GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 32, 32L << 20, 192L << 20);

        private readonly WimReader Owner;
        private readonly ImageDataSource Source;
        private readonly long[] ChunkOffsets;
        private readonly long DataStart;
        private readonly BlockCache Cache;
        private WimDecompressor? Decompressor;

        public WimResourceSource(WimReader Owner, ImageDataSource Source, WimResource Resource)
        {
            this.Owner = Owner;
            this.Source = Source;
            this.Resource = Resource;
            ChunkSize = Resource.ChunkSize;

            if (Resource.Offset < 0 || Resource.UncompressedSize < 0)
                throw new InvalidDataException($"A compressed resource declares offset {Resource.Offset} and size {Resource.UncompressedSize}.");

            long Chunks = Resource.UncompressedSize == 0 ? 1 : ((Resource.UncompressedSize - 1) / ChunkSize) + 1;
            long Entries = Resource.IsSolid ? Chunks : Chunks - 1;
            long TableSpace = Source.Length - Resource.Offset - (Resource.IsSolid ? 16 : 0);

            if (Chunks >= int.MaxValue / 8 || Entries > TableSpace / ChunkEntrySize)
                throw new InvalidDataException($"A resource of {Resource.UncompressedSize} bytes in {ChunkSize} byte chunks has no room for its chunk table at {Resource.Offset}.");

            int Count = (int)Chunks;
            ChunkOffsets = new long[Count + 1];
            DataStart = ReadChunkTable(Count);

            int Capacity = (int)Math.Clamp(DecodeBudget / ChunkSize, 1, 32);
            Cache = new BlockCache(ChunkSize, Capacity);
        }

        public WimResource Resource { get; }

        public int ChunkSize { get; }

        public long ChunkCount => ChunkOffsets.LongLength - 1;

        public override long Length => Resource.UncompressedSize;

        private int ChunkEntrySize => !Resource.IsSolid && Resource.UncompressedSize > uint.MaxValue ? 8 : 4;

        private long ReadChunkTable(int Count)
        {
            if (Resource.IsSolid)
            {
                int TableBytes = Count * 4;
                byte[] Buffer = ArrayPool<byte>.Shared.Rent(TableBytes);

                try
                {
                    Span<byte> Table = Buffer.AsSpan(0, TableBytes);
                    Source.ReadExact(Resource.Offset + 16, Table);

                    long Running = 0;
                    for (int i = 0; i < Count; i++)
                    {
                        ChunkOffsets[i] = Running;
                        Running += BinaryPrimitives.ReadUInt32LittleEndian(Table.Slice(i * 4));
                    }

                    ChunkOffsets[Count] = Running;
                    return Resource.Offset + 16 + TableBytes;
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(Buffer);
                }
            }

            int EntrySize = ChunkEntrySize;
            int Entries = Count - 1;
            int Bytes = Entries * EntrySize;

            ChunkOffsets[0] = 0;

            if (Entries > 0)
            {
                byte[] Buffer = ArrayPool<byte>.Shared.Rent(Bytes);

                try
                {
                    Span<byte> Table = Buffer.AsSpan(0, Bytes);
                    Source.ReadExact(Resource.Offset, Table);

                    for (int i = 0; i < Entries; i++)
                    {
                        ChunkOffsets[i + 1] = EntrySize == 4
                            ? BinaryPrimitives.ReadUInt32LittleEndian(Table.Slice(i * 4))
                            : (long)BinaryPrimitives.ReadUInt64LittleEndian(Table.Slice(i * 8));
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(Buffer);
                }
            }

            ChunkOffsets[Count] = Resource.CompressedSize - Bytes;
            return Resource.Offset + Bytes;
        }

        public override int Read(long Offset, Span<byte> Buffer)
        {
            if (Offset >= Resource.UncompressedSize || Buffer.Length == 0)
                return 0;

            long Index = Offset / ChunkSize;
            int Inside = (int)(Offset - (Index * ChunkSize));

            if (!Cache.TryGet(Index, out ReadOnlySpan<byte> Chunk))
                Chunk = DecodeIntoCache(Index);

            int Count = Math.Min(Buffer.Length, Chunk.Length - Inside);
            Chunk.Slice(Inside, Count).CopyTo(Buffer);
            return Count;
        }

        private ReadOnlySpan<byte> DecodeIntoCache(long Index)
        {
            Decompressor ??= Owner.RentDecompressor(Resource);
            Span<byte> Slot = Cache.Reserve(Index, ChunkLength(Index));

            try
            {
                DecodeChunks(Index, 1, Slot, Decompressor);
            }
            catch
            {
                Cache.Invalidate();
                throw;
            }

            return Slot;
        }

        public int ChunkLength(long Index)
        {
            return (int)Math.Min(ChunkSize, Resource.UncompressedSize - (Index * ChunkSize));
        }

        /// <summary>
        /// Decodes <paramref name="Count"/> consecutive chunks into <paramref name="Target"/>, which must be exactly as
        /// long as those chunks. Their compressed data is fetched in one read. Callers on different threads may decode
        /// at once, each with its own decompressor and target.
        /// </summary>
        public void DecodeChunks(long First, int Count, Span<byte> Target, WimDecompressor Decompressor)
        {
            long CompressedStart = ChunkOffsets[First];
            long CompressedTotal = ChunkOffsets[First + Count] - CompressedStart;

            if (CompressedTotal <= 0 || CompressedTotal > Target.Length + (4096L * Count) || CompressedTotal > int.MaxValue)
                throw new InvalidDataException($"Chunks {First} to {First + Count - 1} declare {CompressedTotal} compressed bytes against {Target.Length} uncompressed.");

            Span<byte> Compressed = Decompressor.RentInput((int)CompressedTotal);
            Source.ReadExact(DataStart + CompressedStart, Compressed);

            int Input = 0;
            int Output = 0;

            for (long Index = First; Index < First + Count; Index++)
            {
                long CompressedSize = ChunkOffsets[Index + 1] - ChunkOffsets[Index];
                int Length = ChunkLength(Index);

                if (CompressedSize <= 0 || CompressedSize > Length + 4096L || CompressedSize > Compressed.Length - Input)
                    throw new InvalidDataException($"Chunk {Index} declares a compressed size of {CompressedSize} against an uncompressed size of {Length}.");

                ReadOnlySpan<byte> Chunk = Compressed.Slice(Input, (int)CompressedSize);
                Span<byte> Into = Target.Slice(Output, Length);

                if (CompressedSize == Length)
                    Chunk.CopyTo(Into);
                else if (!Decompressor.Decompress(Chunk, Into))
                    throw new InvalidDataException($"Chunk {Index} of a {Resource.Compression} resource failed to decompress.");

                Input += (int)CompressedSize;
                Output += Length;
            }
        }

        public override void Dispose()
        {
            Cache.Dispose();

            if (Decompressor != null)
            {
                Owner.ReturnDecompressor(Decompressor);
                Decompressor = null;
            }
        }
    }

    internal sealed class WimDecompressor
    {
        private byte[] Input = Array.Empty<byte>();
        private readonly XpressDecompressor? Xpress;
        private readonly LzxDecompressor? Lzx;
        private readonly LzmsDecompressor? Lzms;

        public WimCompression Compression { get; }

        public int ChunkSize { get; }

        public WimDecompressor(WimCompression Compression, int ChunkSize)
        {
            this.Compression = Compression;
            this.ChunkSize = ChunkSize;

            switch (Compression)
            {
                case WimCompression.Xpress:
                    Xpress = new XpressDecompressor();
                    break;
                case WimCompression.Lzx:
                    Lzx = new LzxDecompressor(ChunkSize);
                    break;
                case WimCompression.Lzms:
                    Lzms = new LzmsDecompressor();
                    break;
            }
        }

        /// <summary>
        /// Scratch space for one compressed chunk. A solid chunk runs to tens of megabytes, which is far past what
        /// the shared array pool retains, so the buffer is kept per decompressor instead of rented per chunk.
        /// </summary>
        public Span<byte> RentInput(int Length)
        {
            if (Input.Length < Length)
                Input = new byte[Length];

            return Input.AsSpan(0, Length);
        }

        public bool Decompress(ReadOnlySpan<byte> Input, Span<byte> Output)
        {
            return Compression switch
            {
                WimCompression.Xpress => Xpress!.Decompress(Input, Output),
                WimCompression.Lzx => Lzx!.Decompress(Input, Output),
                WimCompression.Lzms => Lzms!.Decompress(Input, Output),
                _ => false,
            };
        }
    }
}
