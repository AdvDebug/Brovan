using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Brovan.Stores;
using Xunit;

namespace Brovan.Tests
{
    // Data/Stores/make.py wrote these streams from the same data Make builds.
    public sealed class StoreDecoderTests
    {
        private static readonly string[] Words =
        {
            "store", "chunk", "depot", "frame", "block", "window", "offset", "length", "literal", "stream", "table",
            "symbol", "state", "weight", "header", "footer", "match", "repeat", "output", "input", "brovan", "guest",
            "kernel", "thread", "handle", "section", "mapping", "device", "driver", "queue", "event", "timer",
        };

        private static string DataDirectory => Path.Combine(AppContext.BaseDirectory, "Data", "Stores");

        private sealed class Rng
        {
            private uint _x;

            public Rng(uint seed) => _x = seed;

            public uint Next()
            {
                uint x = _x;
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                _x = x;
                return x;
            }
        }

        private static void Text(Rng rng, List<byte> output, int size)
        {
            while (output.Count < size)
            {
                output.AddRange(Encoding.ASCII.GetBytes(Words[rng.Next() % (uint)Words.Length]));
                output.Add(rng.Next() % 16 == 0 ? (byte)'\n' : (byte)' ');
            }
        }

        private static byte[] Make(string kind, int size)
        {
            Rng rng = new(0x2545F491);
            List<byte> output = new(size + 4096);
            switch (kind)
            {
                case "text":
                    Text(rng, output, size);
                    break;
                case "random":
                    while (output.Count < size)
                        output.Add((byte)rng.Next());
                    break;
                case "zeros":
                    output.AddRange(new byte[size]);
                    break;
                case "mixed":
                    while (output.Count < size)
                    {
                        uint choice = rng.Next() % 4;
                        if (choice == 0)
                        {
                            Text(rng, output, output.Count + 2000);
                        }
                        else if (choice == 1)
                        {
                            for (int i = 0; i < 500; i++)
                                output.Add((byte)rng.Next());
                        }
                        else if (choice == 2 && output.Count > 0)
                        {
                            int start = (int)(rng.Next() % (uint)output.Count);
                            output.AddRange(output.GetRange(start, Math.Min(3000, output.Count - start)));
                        }
                        else
                        {
                            output.AddRange(new byte[300]);
                        }
                    }
                    break;
            }
            return output.Take(size).ToArray();
        }

        public static IEnumerable<object[]> Vectors(string codec) =>
            Directory.EnumerateFiles(DataDirectory, codec + "-*").Select(path => new object[] { Path.GetFileName(path) });

        public static IEnumerable<object[]> ZstdVectors() => Vectors("zstd");

        public static IEnumerable<object[]> LzmaVectors() => Vectors("lzma");

        private static byte[] Expected(string name)
        {
            string[] parts = name.Split('-');
            return Make(parts[1], int.Parse(parts[2]));
        }

        private static void DecodeLzma(byte[] stream, Span<byte> output) =>
            LzmaDecoder.Decode(stream.AsSpan(0, 5), stream.AsSpan(5), output);

        [Theory]
        [MemberData(nameof(ZstdVectors))]
        public void ZstdDecodesWhatTheReferenceMade(string name)
        {
            byte[] expected = Expected(name);
            byte[] output = new byte[expected.Length];
            ZstdDecoder.Decode(File.ReadAllBytes(Path.Combine(DataDirectory, name)), output);
            Assert.True(expected.AsSpan().SequenceEqual(output));
        }

        [Theory]
        [MemberData(nameof(LzmaVectors))]
        public void LzmaDecodesWhatTheReferenceMade(string name)
        {
            byte[] expected = Expected(name);
            byte[] output = new byte[expected.Length];
            DecodeLzma(File.ReadAllBytes(Path.Combine(DataDirectory, name)), output);
            Assert.True(expected.AsSpan().SequenceEqual(output));
        }

        [Fact]
        public void CutStreamsFailCleanly()
        {
            foreach (object[] vector in ZstdVectors().Concat(LzmaVectors()))
            {
                string name = (string)vector[0];
                byte[] stream = File.ReadAllBytes(Path.Combine(DataDirectory, name));
                byte[] output = new byte[Expected(name).Length];
                bool lzma = name.StartsWith("lzma");
                foreach (int length in new[] { 0, 3, 5, 6, stream.Length / 2, stream.Length - 1 })
                {
                    if (length >= stream.Length || (lzma && length < 5))
                        continue;
                    byte[] cut = stream.AsSpan(0, length).ToArray();
                    Assert.Throws<InvalidDataException>(() =>
                    {
                        if (lzma)
                            DecodeLzma(cut, output);
                        else
                            ZstdDecoder.Decode(cut, output);
                    });
                }
            }
        }

        [Fact]
        public void WrongSizesFail()
        {
            byte[] one = File.ReadAllBytes(Path.Combine(DataDirectory, "lzma-text-1-p6-302.lzma"));
            one[^1] ^= 1;
            Assert.Throws<InvalidDataException>(() => DecodeLzma(one, new byte[1]));
            byte[] text = File.ReadAllBytes(Path.Combine(DataDirectory, "lzma-text-200000-p6-302.lzma"));
            Assert.Throws<InvalidDataException>(() => DecodeLzma(text, new byte[1]));
            Assert.Throws<InvalidDataException>(() => DecodeLzma(text, new byte[199999]));
            byte[] zstd = File.ReadAllBytes(Path.Combine(DataDirectory, "zstd-text-200000-l3.zst"));
            Assert.Throws<InvalidDataException>(() => ZstdDecoder.Decode(zstd, new byte[199999]));
            Assert.Throws<InvalidDataException>(() => ZstdDecoder.Decode(zstd, new byte[200001]));
            byte[] noSize = File.ReadAllBytes(Path.Combine(DataDirectory, "zstd-text-200000-l3-nosize.zst"));
            Assert.Throws<InvalidDataException>(() => ZstdDecoder.Decode(noSize, new byte[200001]));
            byte[] lzma = File.ReadAllBytes(Path.Combine(DataDirectory, "lzma-text-200000-p6-302.lzma"));
            Assert.Throws<InvalidDataException>(() => DecodeLzma(lzma, new byte[200500]));
        }

        [Fact]
        public void DamagedStreamsStayInBounds()
        {
            Random random = new(1234);
            foreach (object[] vector in ZstdVectors().Concat(LzmaVectors()))
            {
                string name = (string)vector[0];
                byte[] stream = File.ReadAllBytes(Path.Combine(DataDirectory, name));
                byte[] output = new byte[Expected(name).Length];
                bool lzma = name.StartsWith("lzma");
                for (int round = 0; round < 60; round++)
                {
                    byte[] damaged = (byte[])stream.Clone();
                    int changes = 1 + random.Next(4);
                    for (int i = 0; i < changes; i++)
                        damaged[random.Next(damaged.Length)] = (byte)random.Next(256);
                    try
                    {
                        if (lzma)
                            DecodeLzma(damaged, output);
                        else
                            ZstdDecoder.Decode(damaged, output);
                    }
                    catch (InvalidDataException)
                    {
                    }
                }
            }
        }

        [Fact]
        public void DecodingAllocatesOnlyOnce()
        {
            byte[] zstd = File.ReadAllBytes(Path.Combine(DataDirectory, "zstd-mixed-300000-l9.zst"));
            byte[] lzma = File.ReadAllBytes(Path.Combine(DataDirectory, "lzma-mixed-300000-p9-302.lzma"));
            byte[] output = new byte[300000];
            ZstdDecoder.Decode(zstd, output);
            DecodeLzma(lzma, output);
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 3; i++)
            {
                ZstdDecoder.Decode(zstd, output);
                DecodeLzma(lzma, output);
            }
            Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
        }
    }
}
