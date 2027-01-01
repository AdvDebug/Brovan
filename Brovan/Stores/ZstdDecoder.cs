using System;
using System.Buffers.Binary;
using System.IO;
using System.Numerics;
using Brovan.Core.Helpers.WindowsImage;

namespace Brovan.Stores
{
    // Zstandard, decode only, from RFC 8878: one frame without a dictionary.
    internal sealed class ZstdDecoder
    {
        private const uint Magic = 0xFD2FB528;
        private const int MaxBlockSize = 128 << 10;
        private const int MaxHuffmanBits = 11;
        private const int MaxWeightSymbol = 12;
        private const int MaxLiteralLengthSymbol = 35;
        private const int MaxMatchLengthSymbol = 52;
        private const int MaxOffsetSymbol = 31;

        // RFC 8878 3.1.1.3.2.2, predefined distributions.
        private static readonly short[] LiteralLengthDefaults =
        {
            4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
            -1, -1, -1, -1,
        };

        private static readonly short[] MatchLengthDefaults =
        {
            1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
        };

        private static readonly short[] OffsetDefaults =
        {
            1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
        };

        // RFC 8878 3.1.1.3.2.1.1, baselines and extra bits.
        private static readonly int[] LiteralLengthBase =
        {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512,
            1024, 2048, 4096, 8192, 16384, 32768, 65536,
        };

        private static readonly byte[] LiteralLengthBits =
        {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        };

        private static readonly int[] MatchLengthBase =
        {
            3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
            33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539,
        };

        private static readonly byte[] MatchLengthBits =
        {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        };

        [ThreadStatic]
        private static ZstdDecoder _cached;

        private readonly byte[] _literals = new byte[MaxBlockSize];
        private readonly byte[] _huffmanSymbol = new byte[1 << MaxHuffmanBits];
        private readonly byte[] _huffmanBits = new byte[1 << MaxHuffmanBits];
        private readonly byte[] _weights = new byte[256];
        private readonly short[] _counts = new short[64];
        private readonly ushort[] _next = new ushort[64];
        private readonly FseTable _weightTable = new(6);
        private readonly FseTable _literalLengths = new(9);
        private readonly FseTable _matchLengths = new(9);
        private readonly FseTable _offsets = new(8);
        private int _huffmanMaxBits;
        private int _rep1;
        private int _rep2;
        private int _rep3;
        private long _window;

        private sealed class FseTable
        {
            public readonly byte[] Symbol;
            public readonly byte[] Bits;
            public readonly ushort[] Base;
            public int AccuracyLog;
            public bool Ready;

            public FseTable(int maxLog)
            {
                Symbol = new byte[1 << maxLog];
                Bits = new byte[1 << maxLog];
                Base = new ushort[1 << maxLog];
            }
        }

        // Reads a stream written from its end: the highest set bit of the last byte marks where the data starts.
        // Bits past the beginning read as zeros and drive Remaining below zero.
        private ref struct BackwardBits
        {
            private readonly ReadOnlySpan<byte> _data;
            private long _remaining;

            public BackwardBits(ReadOnlySpan<byte> data)
            {
                if (data.IsEmpty || data[^1] == 0)
                    throw new InvalidDataException("A zstd bit stream has no end mark.");
                _data = data;
                _remaining = (long)(data.Length - 1) * 8 + HighBit(data[^1]);
            }

            public long Remaining => _remaining;

            public uint Peek(int count)
            {
                if (count == 0 || _remaining <= 0)
                    return 0;
                long start = _remaining - count;
                long from = Math.Max(start, 0);
                int first = (int)(from >> 3);
                int last = (int)((_remaining - 1) >> 3);
                ulong value = 0;
                for (int i = last; i >= first; i--)
                    value = value << 8 | _data[i];
                value >>= (int)(from & 7);
                value &= (1UL << (int)(_remaining - from)) - 1;
                return (uint)(value << (int)(from - start));
            }

            public void Consume(int count) => _remaining -= count;

            public uint Read(int count)
            {
                uint value = Peek(count);
                _remaining -= count;
                return value;
            }
        }

        private ref struct ForwardBits
        {
            private readonly ReadOnlySpan<byte> _data;
            private long _position;

            public ForwardBits(ReadOnlySpan<byte> data)
            {
                _data = data;
                _position = 0;
            }

            public int BytesUsed => (int)((_position + 7) >> 3);

            public uint Peek(int count)
            {
                int first = (int)(_position >> 3);
                int last = (int)Math.Min((_position + count - 1) >> 3, _data.Length - 1);
                ulong value = 0;
                for (int i = last; i >= first; i--)
                    value = value << 8 | _data[i];
                return (uint)((value >> (int)(_position & 7)) & ((1UL << count) - 1));
            }

            public void Consume(int count)
            {
                _position += count;
                if (_position > (long)_data.Length * 8)
                    throw new InvalidDataException("A zstd table description ends early.");
            }

            public uint Read(int count)
            {
                uint value = Peek(count);
                Consume(count);
                return value;
            }
        }

        public static void Decode(ReadOnlySpan<byte> frame, Span<byte> output)
        {
            ZstdDecoder decoder = _cached ??= new ZstdDecoder();
            decoder.Run(frame, output, true);
        }

        public static int DecodeUpTo(ReadOnlySpan<byte> frame, Span<byte> output)
        {
            ZstdDecoder decoder = _cached ??= new ZstdDecoder();
            return decoder.Run(frame, output, false);
        }

        private static int HighBit(uint value) => 31 - BitOperations.LeadingZeroCount(value);

        private static void Need(ReadOnlySpan<byte> data, int count)
        {
            if (data.Length < count)
                throw new InvalidDataException("A zstd frame ends early.");
        }

        private int Run(ReadOnlySpan<byte> frame, Span<byte> output, bool exact)
        {
            Need(frame, 5);
            if (BinaryPrimitives.ReadUInt32LittleEndian(frame) != Magic)
                throw new InvalidDataException("The data is not a zstd frame.");
            int p = 4;
            byte descriptor = frame[p++];
            int contentSizeFlag = descriptor >> 6;
            bool singleSegment = (descriptor & 0x20) != 0;
            if ((descriptor & 0x08) != 0)
                throw new InvalidDataException("The zstd frame sets a reserved bit.");
            bool checksum = (descriptor & 0x04) != 0;
            int dictionaryBytes = (descriptor & 3) switch { 0 => 0, 1 => 1, 2 => 2, _ => 4 };
            int contentSizeBytes = contentSizeFlag switch { 0 => singleSegment ? 1 : 0, 1 => 2, 2 => 4, _ => 8 };
            long window = output.Length;
            if (!singleSegment)
            {
                Need(frame, p + 1);
                long windowBase = 1L << (10 + (frame[p] >> 3));
                window = windowBase + windowBase / 8 * (frame[p] & 7);
                p++;
            }
            Need(frame, p + dictionaryBytes + contentSizeBytes);
            ulong dictionary = 0;
            for (int i = dictionaryBytes - 1; i >= 0; i--)
                dictionary = dictionary << 8 | frame[p + i];
            if (dictionary != 0)
                throw new InvalidDataException("The zstd frame needs a dictionary.");
            p += dictionaryBytes;
            if (contentSizeBytes > 0)
            {
                ulong contentSize = 0;
                for (int i = contentSizeBytes - 1; i >= 0; i--)
                    contentSize = contentSize << 8 | frame[p + i];
                if (contentSizeBytes == 2)
                    contentSize += 256;
                if (exact ? contentSize != (ulong)output.Length : contentSize > (ulong)output.Length)
                    throw new InvalidDataException("The zstd frame has another size.");
                p += contentSizeBytes;
            }

            _rep1 = 1;
            _rep2 = 4;
            _rep3 = 8;
            _huffmanMaxBits = 0;
            _literalLengths.Ready = false;
            _matchLengths.Ready = false;
            _offsets.Ready = false;
            _window = window;
            int blockLimit = (int)Math.Min(window, MaxBlockSize);

            int position = 0;
            bool last;
            do
            {
                Need(frame[p..], 3);
                int header = frame[p] | frame[p + 1] << 8 | frame[p + 2] << 16;
                p += 3;
                last = (header & 1) != 0;
                int size = header >> 3;
                if (size > blockLimit)
                    throw new InvalidDataException("A zstd block is too large.");
                switch ((header >> 1) & 3)
                {
                    case 0:
                        Need(frame[p..], size);
                        if (size > output.Length - position)
                            throw new InvalidDataException("The zstd frame runs past its size.");
                        frame.Slice(p, size).CopyTo(output[position..]);
                        p += size;
                        position += size;
                        break;
                    case 1:
                        Need(frame[p..], 1);
                        if (size > output.Length - position)
                            throw new InvalidDataException("The zstd frame runs past its size.");
                        output.Slice(position, size).Fill(frame[p]);
                        p += 1;
                        position += size;
                        break;
                    case 2:
                        Need(frame[p..], size);
                        int start = position;
                        DecodeBlock(frame.Slice(p, size), output, ref position);
                        if (position - start > blockLimit)
                            throw new InvalidDataException("A zstd block holds more than its window allows.");
                        p += size;
                        break;
                    default:
                        throw new InvalidDataException("A zstd block has a reserved type.");
                }
            }
            while (!last);

            if (checksum)
                p += 4;
            if (p != frame.Length)
                throw new InvalidDataException("The zstd frame does not end where its data ends.");
            if (exact && position != output.Length)
                throw new InvalidDataException("The zstd frame is shorter than its size.");
            return position;
        }

        private void DecodeBlock(ReadOnlySpan<byte> block, Span<byte> output, ref int position)
        {
            int used = DecodeLiterals(block, out int literalCount);
            DecodeSequences(block[used..], literalCount, output, ref position);
        }

        private int DecodeLiterals(ReadOnlySpan<byte> block, out int literalCount)
        {
            Need(block, 1);
            int type = block[0] & 3;
            int sizeFormat = (block[0] >> 2) & 3;
            if (type <= 1)
            {
                int header;
                int size;
                switch (sizeFormat)
                {
                    case 0:
                    case 2:
                        header = 1;
                        size = block[0] >> 3;
                        break;
                    case 1:
                        Need(block, 2);
                        header = 2;
                        size = (block[0] >> 4) + (block[1] << 4);
                        break;
                    default:
                        Need(block, 3);
                        header = 3;
                        size = (block[0] >> 4) + (block[1] << 4) + (block[2] << 12);
                        break;
                }
                if (size > MaxBlockSize)
                    throw new InvalidDataException("A zstd literals section is too large.");
                literalCount = size;
                if (type == 0)
                {
                    Need(block, header + size);
                    block.Slice(header, size).CopyTo(_literals);
                    return header + size;
                }
                Need(block, header + 1);
                _literals.AsSpan(0, size).Fill(block[header]);
                return header + 1;
            }

            int headerSize = sizeFormat <= 1 ? 3 : sizeFormat == 2 ? 4 : 5;
            Need(block, headerSize);
            ulong value = 0;
            for (int i = headerSize - 1; i >= 0; i--)
                value = value << 8 | block[i];
            int regenerated;
            int compressed;
            switch (sizeFormat)
            {
                case 0:
                case 1:
                    regenerated = (int)(value >> 4) & 0x3FF;
                    compressed = (int)(value >> 14) & 0x3FF;
                    break;
                case 2:
                    regenerated = (int)(value >> 4) & 0x3FFF;
                    compressed = (int)(value >> 18) & 0x3FFF;
                    break;
                default:
                    regenerated = (int)(value >> 4) & 0x3FFFF;
                    compressed = (int)(value >> 22) & 0x3FFFF;
                    break;
            }
            if (regenerated > MaxBlockSize)
                throw new InvalidDataException("A zstd literals section is too large.");
            Need(block, headerSize + compressed);
            ReadOnlySpan<byte> data = block.Slice(headerSize, compressed);
            if (type == 2)
                data = data[ReadHuffmanTable(data)..];
            else if (_huffmanMaxBits == 0)
                throw new InvalidDataException("A zstd block repeats a Huffman table it does not have.");

            Span<byte> literals = _literals.AsSpan(0, regenerated);
            if (sizeFormat == 0)
            {
                DecodeHuffmanStream(data, literals);
            }
            else
            {
                Need(data, 6);
                int size1 = BinaryPrimitives.ReadUInt16LittleEndian(data);
                int size2 = BinaryPrimitives.ReadUInt16LittleEndian(data[2..]);
                int size3 = BinaryPrimitives.ReadUInt16LittleEndian(data[4..]);
                int size4 = data.Length - 6 - size1 - size2 - size3;
                int segment = (regenerated + 3) / 4;
                if (size4 < 0 || 3 * segment > regenerated)
                    throw new InvalidDataException("A zstd literals jump table is not valid.");
                ReadOnlySpan<byte> streams = data[6..];
                DecodeHuffmanStream(streams[..size1], literals[..segment]);
                DecodeHuffmanStream(streams.Slice(size1, size2), literals.Slice(segment, segment));
                DecodeHuffmanStream(streams.Slice(size1 + size2, size3), literals.Slice(2 * segment, segment));
                DecodeHuffmanStream(streams[(size1 + size2 + size3)..], literals[(3 * segment)..]);
            }
            literalCount = regenerated;
            return headerSize + compressed;
        }

        private int ReadHuffmanTable(ReadOnlySpan<byte> data)
        {
            Need(data, 1);
            int header = data[0];
            int weightCount;
            int used;
            if (header >= 128)
            {
                weightCount = header - 127;
                int bytes = (weightCount + 1) / 2;
                Need(data, 1 + bytes);
                for (int i = 0; i < weightCount; i++)
                {
                    byte pair = data[1 + i / 2];
                    _weights[i] = (byte)(i % 2 == 0 ? pair >> 4 : pair & 15);
                }
                used = 1 + bytes;
            }
            else
            {
                if (header == 0)
                    throw new InvalidDataException("A zstd Huffman table is empty.");
                Need(data, 1 + header);
                weightCount = DecodeWeights(data.Slice(1, header));
                used = 1 + header;
            }

            int sum = 0;
            for (int i = 0; i < weightCount; i++)
            {
                int weight = _weights[i];
                if (weight > MaxHuffmanBits)
                    throw new InvalidDataException("A zstd Huffman weight is too large.");
                if (weight > 0)
                    sum += 1 << (weight - 1);
            }
            if (sum == 0 || weightCount > 255)
                throw new InvalidDataException("A zstd Huffman table is not valid.");
            int maxBits = HighBit((uint)sum) + 1;
            int left = (1 << maxBits) - sum;
            if (maxBits > MaxHuffmanBits || (left & (left - 1)) != 0)
                throw new InvalidDataException("A zstd Huffman table is not valid.");
            _weights[weightCount++] = (byte)(HighBit((uint)left) + 1);

            int position = 0;
            for (int weight = 1; weight <= maxBits; weight++)
            {
                for (int symbol = 0; symbol < weightCount; symbol++)
                {
                    if (_weights[symbol] != weight)
                        continue;
                    int entries = 1 << (weight - 1);
                    _huffmanSymbol.AsSpan(position, entries).Fill((byte)symbol);
                    _huffmanBits.AsSpan(position, entries).Fill((byte)(maxBits + 1 - weight));
                    position += entries;
                }
            }
            _huffmanMaxBits = maxBits;
            return used;
        }

        private int DecodeWeights(ReadOnlySpan<byte> data)
        {
            int used = ReadCounts(data, MaxWeightSymbol, 6, out int accuracyLog, out int symbols);
            Build(_weightTable, _counts.AsSpan(0, symbols), accuracyLog);
            BackwardBits bits = new(data[used..]);
            int state1 = (int)bits.Read(accuracyLog);
            int state2 = (int)bits.Read(accuracyLog);
            int count = 0;
            while (true)
            {
                if (count > 253)
                    throw new InvalidDataException("A zstd Huffman table has too many weights.");
                _weights[count++] = _weightTable.Symbol[state1];
                state1 = _weightTable.Base[state1] + (int)bits.Read(_weightTable.Bits[state1]);
                if (bits.Remaining < 0)
                {
                    _weights[count++] = _weightTable.Symbol[state2];
                    return count;
                }
                if (count > 253)
                    throw new InvalidDataException("A zstd Huffman table has too many weights.");
                _weights[count++] = _weightTable.Symbol[state2];
                state2 = _weightTable.Base[state2] + (int)bits.Read(_weightTable.Bits[state2]);
                if (bits.Remaining < 0)
                {
                    _weights[count++] = _weightTable.Symbol[state1];
                    return count;
                }
            }
        }

        private void DecodeHuffmanStream(ReadOnlySpan<byte> data, Span<byte> destination)
        {
            BackwardBits bits = new(data);
            int maxBits = _huffmanMaxBits;
            for (int i = 0; i < destination.Length; i++)
            {
                int index = (int)bits.Peek(maxBits);
                destination[i] = _huffmanSymbol[index];
                bits.Consume(_huffmanBits[index]);
            }
            if (bits.Remaining != 0)
                throw new InvalidDataException("A zstd literals stream does not end where its data ends.");
        }

        // RFC 8878 4.1.1, the normalized counts of an FSE table.
        private int ReadCounts(ReadOnlySpan<byte> data, int maxSymbol, int maxLog, out int accuracyLog, out int symbols)
        {
            ForwardBits bits = new(data);
            accuracyLog = (int)bits.Read(4) + 5;
            if (accuracyLog > maxLog)
                throw new InvalidDataException("A zstd table is too precise.");
            int remaining = (1 << accuracyLog) + 1;
            int threshold = 1 << accuracyLog;
            int bitCount = accuracyLog + 1;
            int symbol = 0;
            bool previousZero = false;
            while (remaining > 1)
            {
                if (previousZero)
                {
                    int repeat;
                    do
                    {
                        repeat = (int)bits.Read(2);
                        for (int i = 0; i < repeat; i++)
                        {
                            if (symbol > maxSymbol)
                                throw new InvalidDataException("A zstd table has too many symbols.");
                            _counts[symbol++] = 0;
                        }
                    }
                    while (repeat == 3);
                }
                if (symbol > maxSymbol)
                    throw new InvalidDataException("A zstd table has too many symbols.");
                int max = 2 * threshold - 1 - remaining;
                uint value = bits.Peek(bitCount);
                int count;
                if ((value & (uint)(threshold - 1)) < (uint)max)
                {
                    count = (int)(value & (uint)(threshold - 1));
                    bits.Consume(bitCount - 1);
                }
                else
                {
                    count = (int)(value & (uint)(2 * threshold - 1));
                    if (count >= threshold)
                        count -= max;
                    bits.Consume(bitCount);
                }
                count--;
                remaining -= count < 0 ? -count : count;
                _counts[symbol++] = (short)count;
                previousZero = count == 0;
                if (remaining < 1)
                    throw new InvalidDataException("A zstd table adds up to more than its size.");
                while (remaining < threshold)
                {
                    bitCount--;
                    threshold >>= 1;
                }
            }
            if (remaining != 1)
                throw new InvalidDataException("A zstd table does not add up to its size.");
            symbols = symbol;
            return bits.BytesUsed;
        }

        // RFC 8878 4.1.1, spreading symbols over the decoding table.
        private void Build(FseTable table, ReadOnlySpan<short> counts, int accuracyLog)
        {
            int size = 1 << accuracyLog;
            int high = size - 1;
            for (int symbol = 0; symbol < counts.Length; symbol++)
            {
                if (counts[symbol] == -1)
                {
                    table.Symbol[high--] = (byte)symbol;
                    _next[symbol] = 1;
                }
                else
                {
                    _next[symbol] = (ushort)counts[symbol];
                }
            }
            int step = (size >> 1) + (size >> 3) + 3;
            int mask = size - 1;
            int position = 0;
            for (int symbol = 0; symbol < counts.Length; symbol++)
            {
                for (int i = 0; i < counts[symbol]; i++)
                {
                    table.Symbol[position] = (byte)symbol;
                    do
                        position = (position + step) & mask;
                    while (position > high);
                }
            }
            if (position != 0)
                throw new InvalidDataException("A zstd table is not valid.");
            for (int state = 0; state < size; state++)
            {
                int symbol = table.Symbol[state];
                int next = _next[symbol]++;
                int bits = accuracyLog - HighBit((uint)next);
                table.Bits[state] = (byte)bits;
                table.Base[state] = (ushort)((next << bits) - size);
            }
            table.AccuracyLog = accuracyLog;
            table.Ready = true;
        }

        private int ReadTable(FseTable table, int mode, ReadOnlySpan<byte> data, short[] defaults, int defaultLog,
            int maxSymbol, int maxLog)
        {
            switch (mode)
            {
                case 0:
                    Build(table, defaults, defaultLog);
                    return 0;
                case 1:
                    Need(data, 1);
                    if (data[0] > maxSymbol)
                        throw new InvalidDataException("A zstd table repeats a symbol out of range.");
                    table.Symbol[0] = data[0];
                    table.Bits[0] = 0;
                    table.Base[0] = 0;
                    table.AccuracyLog = 0;
                    table.Ready = true;
                    return 1;
                case 2:
                    int used = ReadCounts(data, maxSymbol, maxLog, out int accuracyLog, out int symbols);
                    Build(table, _counts.AsSpan(0, symbols), accuracyLog);
                    return used;
                default:
                    if (!table.Ready)
                        throw new InvalidDataException("A zstd block repeats a table it does not have.");
                    return 0;
            }
        }

        private void DecodeSequences(ReadOnlySpan<byte> data, int literalCount, Span<byte> output, ref int position)
        {
            Need(data, 1);
            int count;
            int p;
            if (data[0] == 0)
            {
                if (data.Length != 1)
                    throw new InvalidDataException("A zstd block has data after its literals.");
                CopyLiterals(0, literalCount, output, ref position);
                return;
            }
            if (data[0] < 128)
            {
                count = data[0];
                p = 1;
            }
            else if (data[0] < 255)
            {
                Need(data, 2);
                count = ((data[0] - 128) << 8) + data[1];
                p = 2;
            }
            else
            {
                Need(data, 3);
                count = data[1] + (data[2] << 8) + 0x7F00;
                p = 3;
            }
            Need(data, p + 1);
            int modes = data[p++];
            if ((modes & 3) != 0)
                throw new InvalidDataException("A zstd block sets reserved mode bits.");
            p += ReadTable(_literalLengths, modes >> 6, data[p..], LiteralLengthDefaults, 6, MaxLiteralLengthSymbol, 9);
            p += ReadTable(_offsets, (modes >> 4) & 3, data[p..], OffsetDefaults, 5, MaxOffsetSymbol, 8);
            p += ReadTable(_matchLengths, (modes >> 2) & 3, data[p..], MatchLengthDefaults, 6, MaxMatchLengthSymbol, 9);

            BackwardBits bits = new(data[p..]);
            int literalState = (int)bits.Read(_literalLengths.AccuracyLog);
            int offsetState = (int)bits.Read(_offsets.AccuracyLog);
            int matchState = (int)bits.Read(_matchLengths.AccuracyLog);
            int literalPosition = 0;
            for (int i = 0; i < count; i++)
            {
                int offsetCode = _offsets.Symbol[offsetState];
                int matchCode = _matchLengths.Symbol[matchState];
                int literalCode = _literalLengths.Symbol[literalState];
                if (offsetCode > MaxOffsetSymbol)
                    throw new InvalidDataException("A zstd offset code is out of range.");
                long offsetValue = (1L << offsetCode) + bits.Read(offsetCode);
                int matchLength = MatchLengthBase[matchCode] + (int)bits.Read(MatchLengthBits[matchCode]);
                int literalLength = LiteralLengthBase[literalCode] + (int)bits.Read(LiteralLengthBits[literalCode]);
                int offset = Offset(offsetValue, literalLength);

                if (i + 1 < count)
                {
                    literalState = _literalLengths.Base[literalState] + (int)bits.Read(_literalLengths.Bits[literalState]);
                    matchState = _matchLengths.Base[matchState] + (int)bits.Read(_matchLengths.Bits[matchState]);
                    offsetState = _offsets.Base[offsetState] + (int)bits.Read(_offsets.Bits[offsetState]);
                }

                if (literalLength > literalCount - literalPosition)
                    throw new InvalidDataException("A zstd sequence uses more literals than the block has.");
                CopyLiterals(literalPosition, literalLength, output, ref position);
                literalPosition += literalLength;
                if (offset > position || offset > _window)
                    throw new InvalidDataException("A zstd sequence refers before the start of its frame.");
                if (matchLength > output.Length - position)
                    throw new InvalidDataException("The zstd frame runs past its size.");
                LzOutput.CopyMatch(output, position, offset, matchLength);
                position += matchLength;
            }
            if (bits.Remaining != 0)
                throw new InvalidDataException("A zstd sequences stream does not end where its data ends.");
            CopyLiterals(literalPosition, literalCount - literalPosition, output, ref position);
        }

        // RFC 8878 3.1.1.5, repeat offsets.
        private int Offset(long value, int literalLength)
        {
            if (value > 3)
            {
                if (value - 3 > int.MaxValue)
                    throw new InvalidDataException("A zstd offset is too large.");
                int offset = (int)(value - 3);
                _rep3 = _rep2;
                _rep2 = _rep1;
                _rep1 = offset;
                return offset;
            }
            int index = (int)value - (literalLength == 0 ? 0 : 1);
            if (index == 0)
                return _rep1;
            int chosen = index == 1 ? _rep2 : index == 2 ? _rep3 : _rep1 - 1;
            if (chosen <= 0)
                throw new InvalidDataException("A zstd repeat offset is zero.");
            if (index != 1)
                _rep3 = _rep2;
            _rep2 = _rep1;
            _rep1 = chosen;
            return chosen;
        }

        private void CopyLiterals(int from, int count, Span<byte> output, ref int position)
        {
            if (count > output.Length - position)
                throw new InvalidDataException("The zstd frame runs past its size.");
            _literals.AsSpan(from, count).CopyTo(output[position..]);
            position += count;
        }
    }
}
