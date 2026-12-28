using System;
using System.Text;

namespace Brovan.Stores
{
    internal sealed record QrMatrix(int Version, int Mask, int Size, bool[] Dark);

    // ISO/IEC 18004, byte mode, error correction level M, versions 1 to 10.
    internal static class QrCode
    {
        public const int MaxVersion = 10;

        private static readonly int[] EccPerBlock = { 0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26 };
        private static readonly int[] BlockCount = { 0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5 };
        private static readonly int[] Codewords = { 0, 26, 44, 70, 100, 134, 172, 196, 242, 292, 346 };
        private static readonly int[][] Alignment =
        {
            Array.Empty<int>(), Array.Empty<int>(), new[] { 6, 18 }, new[] { 6, 22 }, new[] { 6, 26 }, new[] { 6, 30 },
            new[] { 6, 34 }, new[] { 6, 22, 38 }, new[] { 6, 24, 42 }, new[] { 6, 26, 46 }, new[] { 6, 28, 50 },
        };

        public static bool Fits(string text) => Encoding.UTF8.GetByteCount(text) <= Capacity(MaxVersion);

        public static QrMatrix Encode(string text)
        {
            byte[] data = Encoding.UTF8.GetBytes(text);
            int version = 1;
            while (version <= MaxVersion && data.Length > Capacity(version))
                version++;
            if (version > MaxVersion)
                throw new ArgumentException("The text is too long for a QR code.", nameof(text));

            byte[] codewords = Interleave(version, Pack(version, data));
            int size = version * 4 + 17;
            bool[] dark = new bool[size * size];
            bool[] function = new bool[size * size];
            DrawFunctionPatterns(version, size, dark, function);
            DrawCodewords(size, codewords, dark, function);

            int bestMask = 0;
            long bestPenalty = long.MaxValue;
            bool[] trial = new bool[dark.Length];
            for (int mask = 0; mask < 8; mask++)
            {
                Array.Copy(dark, trial, dark.Length);
                ApplyMask(size, mask, trial, function);
                DrawFormat(size, mask, trial);
                long penalty = Penalty(size, trial);
                if (penalty < bestPenalty)
                {
                    bestPenalty = penalty;
                    bestMask = mask;
                }
            }
            ApplyMask(size, bestMask, dark, function);
            DrawFormat(size, bestMask, dark);
            return new QrMatrix(version, bestMask, size, dark);
        }

        private static int CountBits(int version) => version <= 9 ? 8 : 16;

        private static int Capacity(int version) => (DataCodewords(version) * 8 - 4 - CountBits(version)) / 8;

        private static int DataCodewords(int version) => Codewords[version] - EccPerBlock[version] * BlockCount[version];

        private static byte[] Pack(int version, byte[] data)
        {
            int capacity = DataCodewords(version);
            byte[] packed = new byte[capacity];
            int bit = 0;

            void Put(int value, int count)
            {
                for (int i = count - 1; i >= 0; i--, bit++)
                {
                    if (((value >> i) & 1) != 0)
                        packed[bit >> 3] |= (byte)(0x80 >> (bit & 7));
                }
            }

            Put(0b0100, 4);
            Put(data.Length, CountBits(version));
            foreach (byte value in data)
                Put(value, 8);
            bit += Math.Min(4, capacity * 8 - bit);
            bit = (bit + 7) & ~7;
            for (int pad = 0; bit < capacity * 8; pad++)
                Put(pad % 2 == 0 ? 0xEC : 0x11, 8);
            return packed;
        }

        private static byte[] Interleave(int version, byte[] data)
        {
            int blocks = BlockCount[version];
            int ecc = EccPerBlock[version];
            int shortBlocks = blocks - Codewords[version] % blocks;
            int shortData = Codewords[version] / blocks - ecc;
            byte[] divisor = Divisor(ecc);
            byte[][] dataBlocks = new byte[blocks][];
            byte[][] eccBlocks = new byte[blocks][];
            for (int i = 0, offset = 0; i < blocks; i++)
            {
                int length = shortData + (i < shortBlocks ? 0 : 1);
                dataBlocks[i] = data.AsSpan(offset, length).ToArray();
                eccBlocks[i] = Remainder(dataBlocks[i], divisor);
                offset += length;
            }

            byte[] result = new byte[Codewords[version]];
            int position = 0;
            for (int i = 0; i <= shortData; i++)
            {
                for (int j = 0; j < blocks; j++)
                {
                    if (i < dataBlocks[j].Length)
                        result[position++] = dataBlocks[j][i];
                }
            }
            for (int i = 0; i < ecc; i++)
            {
                for (int j = 0; j < blocks; j++)
                    result[position++] = eccBlocks[j][i];
            }
            return result;
        }

        private static byte[] Divisor(int degree)
        {
            byte[] result = new byte[degree];
            result[degree - 1] = 1;
            int root = 1;
            for (int i = 0; i < degree; i++)
            {
                for (int j = 0; j < degree; j++)
                {
                    result[j] = Multiply(result[j], root);
                    if (j + 1 < degree)
                        result[j] ^= result[j + 1];
                }
                root = Multiply(root, 2);
            }
            return result;
        }

        private static byte[] Remainder(byte[] data, byte[] divisor)
        {
            byte[] result = new byte[divisor.Length];
            foreach (byte value in data)
            {
                int factor = value ^ result[0];
                Array.Copy(result, 1, result, 0, result.Length - 1);
                result[^1] = 0;
                for (int i = 0; i < result.Length; i++)
                    result[i] ^= Multiply(divisor[i], factor);
            }
            return result;
        }

        // GF(2^8) with the QR polynomial x^8 + x^4 + x^3 + x^2 + 1.
        private static byte Multiply(int x, int y)
        {
            int z = 0;
            for (int i = 7; i >= 0; i--)
            {
                z = (z << 1) ^ ((z >> 7) * 0x11D);
                z ^= ((y >> i) & 1) * x;
            }
            return (byte)z;
        }

        private static void Set(int size, bool[] dark, bool[] function, int row, int column, bool value)
        {
            dark[row * size + column] = value;
            function[row * size + column] = true;
        }

        private static void DrawFunctionPatterns(int version, int size, bool[] dark, bool[] function)
        {
            for (int i = 0; i < size; i++)
            {
                Set(size, dark, function, 6, i, i % 2 == 0);
                Set(size, dark, function, i, 6, i % 2 == 0);
            }
            DrawFinder(size, dark, function, 3, 3);
            DrawFinder(size, dark, function, 3, size - 4);
            DrawFinder(size, dark, function, size - 4, 3);

            int[] positions = Alignment[version];
            int last = positions.Length - 1;
            for (int i = 0; i < positions.Length; i++)
            {
                for (int j = 0; j < positions.Length; j++)
                {
                    if ((i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0))
                        continue;
                    for (int dy = -2; dy <= 2; dy++)
                    {
                        for (int dx = -2; dx <= 2; dx++)
                            Set(size, dark, function, positions[i] + dy, positions[j] + dx, Math.Max(Math.Abs(dx), Math.Abs(dy)) != 1);
                    }
                }
            }

            DrawFormat(size, 0, dark);
            for (int i = 0; i < 9; i++)
            {
                function[8 * size + i] = true;
                function[i * size + 8] = true;
            }
            for (int i = 0; i < 8; i++)
            {
                function[8 * size + size - 1 - i] = true;
                function[(size - 1 - i) * size + 8] = true;
            }

            if (version >= 7)
            {
                int remainder = version;
                for (int i = 0; i < 12; i++)
                    remainder = (remainder << 1) ^ ((remainder >> 11) * 0x1F25);
                int bits = version << 12 | remainder;
                for (int i = 0; i < 18; i++)
                {
                    bool bit = ((bits >> i) & 1) != 0;
                    int a = size - 11 + i % 3;
                    int b = i / 3;
                    Set(size, dark, function, b, a, bit);
                    Set(size, dark, function, a, b, bit);
                }
            }
        }

        private static void DrawFinder(int size, bool[] dark, bool[] function, int row, int column)
        {
            for (int dy = -4; dy <= 4; dy++)
            {
                for (int dx = -4; dx <= 4; dx++)
                {
                    int y = row + dy;
                    int x = column + dx;
                    if (y < 0 || y >= size || x < 0 || x >= size)
                        continue;
                    int distance = Math.Max(Math.Abs(dx), Math.Abs(dy));
                    Set(size, dark, function, y, x, distance != 2 && distance != 4);
                }
            }
        }

        // Level M is format value 0.
        private static void DrawFormat(int size, int mask, bool[] dark)
        {
            int data = mask;
            int remainder = data;
            for (int i = 0; i < 10; i++)
                remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537);
            int bits = (data << 10 | remainder) ^ 0x5412;

            bool Bit(int i) => ((bits >> i) & 1) != 0;

            for (int i = 0; i <= 5; i++)
                dark[i * size + 8] = Bit(i);
            dark[7 * size + 8] = Bit(6);
            dark[8 * size + 8] = Bit(7);
            dark[8 * size + 7] = Bit(8);
            for (int i = 9; i < 15; i++)
                dark[8 * size + 14 - i] = Bit(i);
            for (int i = 0; i < 8; i++)
                dark[8 * size + size - 1 - i] = Bit(i);
            for (int i = 8; i < 15; i++)
                dark[(size - 15 + i) * size + 8] = Bit(i);
            dark[(size - 8) * size + 8] = true;
        }

        private static void DrawCodewords(int size, byte[] codewords, bool[] dark, bool[] function)
        {
            int bit = 0;
            for (int right = size - 1; right >= 1; right -= 2)
            {
                if (right == 6)
                    right = 5;
                bool upward = ((right + 1) & 2) == 0;
                for (int vertical = 0; vertical < size; vertical++)
                {
                    int row = upward ? size - 1 - vertical : vertical;
                    for (int j = 0; j < 2; j++)
                    {
                        int index = row * size + right - j;
                        if (function[index] || bit >= codewords.Length * 8)
                            continue;
                        dark[index] = ((codewords[bit >> 3] >> (7 - (bit & 7))) & 1) != 0;
                        bit++;
                    }
                }
            }
        }

        private static void ApplyMask(int size, int mask, bool[] dark, bool[] function)
        {
            for (int y = 0; y < size; y++)
            {
                for (int x = 0; x < size; x++)
                {
                    bool invert = mask switch
                    {
                        0 => (x + y) % 2 == 0,
                        1 => y % 2 == 0,
                        2 => x % 3 == 0,
                        3 => (x + y) % 3 == 0,
                        4 => (x / 3 + y / 2) % 2 == 0,
                        5 => x * y % 2 + x * y % 3 == 0,
                        6 => (x * y % 2 + x * y % 3) % 2 == 0,
                        _ => ((x + y) % 2 + x * y % 3) % 2 == 0,
                    };
                    int index = y * size + x;
                    if (invert && !function[index])
                        dark[index] = !dark[index];
                }
            }
        }

        private static long Penalty(int size, bool[] dark)
        {
            long penalty = 0;
            for (int line = 0; line < size; line++)
            {
                penalty += LinePenalty(size, dark, line, true);
                penalty += LinePenalty(size, dark, line, false);
            }
            for (int y = 0; y + 1 < size; y++)
            {
                for (int x = 0; x + 1 < size; x++)
                {
                    bool color = dark[y * size + x];
                    if (dark[y * size + x + 1] == color && dark[(y + 1) * size + x] == color && dark[(y + 1) * size + x + 1] == color)
                        penalty += 3;
                }
            }
            int darkCount = 0;
            foreach (bool module in dark)
            {
                if (module)
                    darkCount++;
            }
            int total = size * size;
            int k = (Math.Abs(darkCount * 20 - total * 10) + total - 1) / total - 1;
            penalty += Math.Max(k, 0) * 10;
            return penalty;
        }

        private static long LinePenalty(int size, bool[] dark, int line, bool row)
        {
            bool At(int i) => row ? dark[line * size + i] : dark[i * size + line];

            bool LightAt(int i) => i < 0 || i >= size || !At(i);

            long penalty = 0;
            int run = 1;
            for (int i = 1; i <= size; i++)
            {
                if (i < size && At(i) == At(i - 1))
                {
                    run++;
                    continue;
                }
                if (run >= 5)
                    penalty += 3 + run - 5;
                run = 1;
            }
            for (int i = 0; i + 7 <= size; i++)
            {
                if (At(i) && !At(i + 1) && At(i + 2) && At(i + 3) && At(i + 4) && !At(i + 5) && At(i + 6)
                    && ((LightAt(i - 1) && LightAt(i - 2) && LightAt(i - 3) && LightAt(i - 4))
                        || (LightAt(i + 7) && LightAt(i + 8) && LightAt(i + 9) && LightAt(i + 10))))
                    penalty += 40;
            }
            return penalty;
        }
    }
}
