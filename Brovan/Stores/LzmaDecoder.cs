using System;
using System.Buffers.Binary;
using System.IO;
using Brovan.Core.Helpers.WindowsImage;

namespace Brovan.Stores
{
    // LZMA, decode only, from the LZMA SDK's lzma-specification.txt.
    internal sealed class LzmaDecoder
    {
        private const int NumStates = 12;
        private const int PosBitsMax = 4;
        private const uint MinDictionary = 1 << 12;
        private const int NumLenToPosStates = 4;
        private const int NumAlignBits = 4;
        private const int EndPosModelIndex = 14;
        private const int NumFullDistances = 1 << (EndPosModelIndex >> 1);
        private const int MatchMinLen = 2;
        private const int MaxLiteralBits = 4;
        private const ushort ProbInit = 1024;

        [ThreadStatic]
        private static LzmaDecoder _cached;

        private readonly ushort[] _literals = new ushort[0x300 << MaxLiteralBits];
        private readonly ushort[] _isMatch = new ushort[NumStates << PosBitsMax];
        private readonly ushort[] _isRep = new ushort[NumStates];
        private readonly ushort[] _isRepG0 = new ushort[NumStates];
        private readonly ushort[] _isRepG1 = new ushort[NumStates];
        private readonly ushort[] _isRepG2 = new ushort[NumStates];
        private readonly ushort[] _isRep0Long = new ushort[NumStates << PosBitsMax];
        private readonly ushort[] _posSlot = new ushort[NumLenToPosStates << 6];
        private readonly ushort[] _posDecoders = new ushort[1 + NumFullDistances - EndPosModelIndex];
        private readonly ushort[] _align = new ushort[1 << NumAlignBits];
        private readonly LengthDecoder _length = new();
        private readonly LengthDecoder _repLength = new();

        private sealed class LengthDecoder
        {
            public readonly ushort[] Choice = new ushort[2];
            public readonly ushort[] Low = new ushort[(1 << PosBitsMax) << 3];
            public readonly ushort[] Mid = new ushort[(1 << PosBitsMax) << 3];
            public readonly ushort[] High = new ushort[1 << 8];

            public void Reset()
            {
                Array.Fill(Choice, ProbInit);
                Array.Fill(Low, ProbInit);
                Array.Fill(Mid, ProbInit);
                Array.Fill(High, ProbInit);
            }

            public int Decode(ref RangeDecoder range, int posState)
            {
                if (range.Bit(ref Choice[0]) == 0)
                    return range.Tree(Low.AsSpan(posState << 3, 8), 3);
                if (range.Bit(ref Choice[1]) == 0)
                    return 8 + range.Tree(Mid.AsSpan(posState << 3, 8), 3);
                return 16 + range.Tree(High, 8);
            }
        }

        private ref struct RangeDecoder
        {
            private readonly ReadOnlySpan<byte> _input;
            private int _position;
            private uint _range;
            private uint _code;

            public RangeDecoder(ReadOnlySpan<byte> input)
            {
                if (input.Length < 5 || input[0] != 0)
                    throw new InvalidDataException("The LZMA stream has no valid start.");
                _input = input;
                _position = 5;
                _range = 0xFFFFFFFF;
                _code = (uint)input[1] << 24 | (uint)input[2] << 16 | (uint)input[3] << 8 | input[4];
                if (_code == _range)
                    throw new InvalidDataException("The LZMA stream has no valid start.");
            }

            public bool Finished => _code == 0;

            private void Normalize()
            {
                if (_range >= 1u << 24)
                    return;
                if (_position >= _input.Length)
                    throw new InvalidDataException("The LZMA stream ends early.");
                _range <<= 8;
                _code = _code << 8 | _input[_position++];
            }

            public int Bit(ref ushort probability)
            {
                uint bound = (_range >> 11) * probability;
                int bit;
                if (_code < bound)
                {
                    _range = bound;
                    probability += (ushort)((2048 - probability) >> 5);
                    bit = 0;
                }
                else
                {
                    _range -= bound;
                    _code -= bound;
                    probability -= (ushort)(probability >> 5);
                    bit = 1;
                }
                Normalize();
                return bit;
            }

            public uint Direct(int count)
            {
                uint result = 0;
                for (int i = 0; i < count; i++)
                {
                    _range >>= 1;
                    _code -= _range;
                    uint t = 0 - (_code >> 31);
                    _code += _range & t;
                    if (_code == _range)
                        throw new InvalidDataException("The LZMA stream is damaged.");
                    result = (result << 1) + (t + 1);
                    Normalize();
                }
                return result;
            }

            public int Tree(Span<ushort> probabilities, int bits)
            {
                int m = 1;
                for (int i = 0; i < bits; i++)
                    m = (m << 1) + Bit(ref probabilities[m]);
                return m - (1 << bits);
            }

            public int ReverseTree(Span<ushort> probabilities, int bits)
            {
                int m = 1;
                int symbol = 0;
                for (int i = 0; i < bits; i++)
                {
                    int bit = Bit(ref probabilities[m]);
                    m = (m << 1) + bit;
                    symbol |= bit << i;
                }
                return symbol;
            }
        }

        public static void Decode(ReadOnlySpan<byte> properties, ReadOnlySpan<byte> input, Span<byte> output)
        {
            LzmaDecoder decoder = _cached ??= new LzmaDecoder();
            decoder.Run(properties, input, output);
        }

        private void Run(ReadOnlySpan<byte> properties, ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (properties.Length < 5 || properties[0] >= 9 * 5 * 5)
                throw new InvalidDataException("The LZMA properties are not valid.");
            int lc = properties[0] % 9;
            int lp = properties[0] / 9 % 5;
            int pb = properties[0] / 45;
            if (lc + lp > MaxLiteralBits)
                throw new InvalidDataException("The LZMA stream uses more literal context bits than Brovan supports.");
            uint dictionary = Math.Max(BinaryPrimitives.ReadUInt32LittleEndian(properties[1..]), MinDictionary);

            Array.Fill(_literals, ProbInit, 0, 0x300 << (lc + lp));
            Array.Fill(_isMatch, ProbInit);
            Array.Fill(_isRep, ProbInit);
            Array.Fill(_isRepG0, ProbInit);
            Array.Fill(_isRepG1, ProbInit);
            Array.Fill(_isRepG2, ProbInit);
            Array.Fill(_isRep0Long, ProbInit);
            Array.Fill(_posSlot, ProbInit);
            Array.Fill(_posDecoders, ProbInit);
            Array.Fill(_align, ProbInit);
            _length.Reset();
            _repLength.Reset();

            RangeDecoder range = new(input);
            int pbMask = (1 << pb) - 1;
            int lpMask = (1 << lp) - 1;
            int state = 0;
            uint rep0 = 0, rep1 = 0, rep2 = 0, rep3 = 0;
            int position = 0;
            while (position < output.Length)
            {
                int posState = position & pbMask;
                if (range.Bit(ref _isMatch[(state << PosBitsMax) + posState]) == 0)
                {
                    int previous = position > 0 ? output[position - 1] : 0;
                    int offset = 0x300 * (((position & lpMask) << lc) + (previous >> (8 - lc)));
                    Span<ushort> probabilities = _literals.AsSpan(offset, 0x300);
                    int symbol = 1;
                    if (state >= 7)
                    {
                        if (rep0 >= (uint)position)
                            throw new InvalidDataException("The LZMA stream refers before its start.");
                        int matchByte = output[position - (int)rep0 - 1];
                        while (symbol < 0x100)
                        {
                            int matchBit = (matchByte >> 7) & 1;
                            matchByte <<= 1;
                            int bit = range.Bit(ref probabilities[((1 + matchBit) << 8) + symbol]);
                            symbol = (symbol << 1) | bit;
                            if (matchBit != bit)
                                break;
                        }
                    }
                    while (symbol < 0x100)
                        symbol = (symbol << 1) | range.Bit(ref probabilities[symbol]);
                    output[position++] = (byte)symbol;
                    state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
                    continue;
                }

                int length;
                if (range.Bit(ref _isRep[state]) != 0)
                {
                    if (position == 0)
                        throw new InvalidDataException("The LZMA stream repeats before any output.");
                    if (range.Bit(ref _isRepG0[state]) == 0)
                    {
                        if (range.Bit(ref _isRep0Long[(state << PosBitsMax) + posState]) == 0)
                        {
                            if (rep0 >= (uint)position)
                                throw new InvalidDataException("The LZMA stream refers before its start.");
                            state = state < 7 ? 9 : 11;
                            output[position] = output[position - (int)rep0 - 1];
                            position++;
                            continue;
                        }
                    }
                    else
                    {
                        uint distance;
                        if (range.Bit(ref _isRepG1[state]) == 0)
                        {
                            distance = rep1;
                        }
                        else
                        {
                            if (range.Bit(ref _isRepG2[state]) == 0)
                            {
                                distance = rep2;
                            }
                            else
                            {
                                distance = rep3;
                                rep3 = rep2;
                            }
                            rep2 = rep1;
                        }
                        rep1 = rep0;
                        rep0 = distance;
                    }
                    length = _repLength.Decode(ref range, posState);
                    state = state < 7 ? 8 : 11;
                }
                else
                {
                    rep3 = rep2;
                    rep2 = rep1;
                    rep1 = rep0;
                    length = _length.Decode(ref range, posState);
                    state = state < 7 ? 7 : 10;
                    rep0 = DecodeDistance(ref range, length);
                    if (rep0 == 0xFFFFFFFF)
                        throw new InvalidDataException("The LZMA stream ended before its size.");
                    if (rep0 >= dictionary)
                        throw new InvalidDataException("The LZMA stream refers past its dictionary.");
                }

                length += MatchMinLen;
                if (rep0 >= (uint)position)
                    throw new InvalidDataException("The LZMA stream refers before its start.");
                if (length > output.Length - position)
                    throw new InvalidDataException("The LZMA stream runs past its size.");
                LzOutput.CopyMatch(output, position, (int)rep0 + 1, length);
                position += length;
            }

            // lzma-specification.txt: a stream of known size ends with a zero code or with the end marker.
            if (range.Finished)
                return;
            int lastPosState = position & pbMask;
            if (range.Bit(ref _isMatch[(state << PosBitsMax) + lastPosState]) == 0 || range.Bit(ref _isRep[state]) != 0
                || DecodeDistance(ref range, _length.Decode(ref range, lastPosState)) != 0xFFFFFFFF || !range.Finished)
                throw new InvalidDataException("The LZMA stream holds more than its size.");
        }

        private uint DecodeDistance(ref RangeDecoder range, int length)
        {
            int lenState = Math.Min(length, NumLenToPosStates - 1);
            int slot = range.Tree(_posSlot.AsSpan(lenState << 6, 64), 6);
            if (slot < 4)
                return (uint)slot;
            int directBits = (slot >> 1) - 1;
            uint distance = (uint)((2 | (slot & 1)) << directBits);
            if (slot < EndPosModelIndex)
                return distance + (uint)range.ReverseTree(_posDecoders.AsSpan((int)distance - slot), directBits);
            distance += range.Direct(directBits - NumAlignBits) << NumAlignBits;
            return distance + (uint)range.ReverseTree(_align, NumAlignBits);
        }
    }
}
