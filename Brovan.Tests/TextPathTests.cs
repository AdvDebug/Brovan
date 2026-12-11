using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Xunit;

namespace Brovan.Tests
{
    public sealed class TextPathTests
    {
        private static void CoverEachPixel(ReadOnlySpan<byte> Line, int BytesPerPixel, Span<uint> Target, uint Foreground,
            uint Background, bool Opaque)
        {
            for (int Column = 0; Column < Target.Length; Column++)
            {
                uint Sample = 0;
                for (int B = 0; B < BytesPerPixel; B++)
                    Sample |= (uint)Line[Column * BytesPerPixel + B] << (B * 8);

                if (Sample != 0)
                    Target[Column] = Foreground;
                else if (Opaque)
                    Target[Column] = Background;
            }
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void ACoverageRowMatchesTheRuleOfEachPixel(bool Opaque)
        {
            Random Rng = new Random(Opaque ? 7 : 8);
            for (int Round = 0; Round < 2000; Round++)
            {
                int Count = Round < 70 ? Round : Rng.Next(0, 300);
                uint[] Coverage = new uint[Count + Rng.Next(0, 3)];
                for (int Index = 0; Index < Coverage.Length; Index++)
                {
                    Coverage[Index] = Rng.Next(4) switch
                    {
                        0 => 0x00FFFFFFu,
                        1 => 1u << Rng.Next(32),
                        _ => 0u,
                    };
                }

                uint Foreground = (uint)Rng.NextInt64(0, 1L << 32);
                uint Background = (uint)Rng.NextInt64(0, 1L << 32);
                uint[] Stored = new uint[Count];
                Rng.NextBytes(MemoryMarshal.AsBytes(Stored.AsSpan()));

                uint[] Expected = (uint[])Stored.Clone();
                CoverEachPixel(MemoryMarshal.AsBytes(Coverage.AsSpan()), sizeof(uint), Expected, Foreground, Background, Opaque);

                uint[] Row = (uint[])Stored.Clone();
                TextRows.Cover(Coverage, Row, Foreground, Background, Opaque);
                Assert.Equal(Expected, Row);
            }
        }

        [Fact]
        public void ACoverageRowLeavesTheRestOfTheTargetAlone()
        {
            uint[] Coverage = { 1, 0, 0x80000000, 0, 5, 0, 0, 9, 1 };
            for (int Offset = 0; Offset < 5; Offset++)
            {
                for (int Count = 0; Count + Offset <= Coverage.Length; Count++)
                {
                    uint[] Row = new uint[Coverage.Length + 2];
                    Row.AsSpan().Fill(0x11111111);
                    TextRows.Cover(Coverage.AsSpan(Offset), Row.AsSpan(1 + Offset, Count), 0xAAAAAAAA, 0xBBBBBBBB, true);

                    for (int Index = 0; Index < Row.Length; Index++)
                    {
                        int Column = Index - 1 - Offset;
                        uint Expected = Column < 0 || Column >= Count ? 0x11111111
                            : Coverage[Offset + Column] != 0 ? 0xAAAAAAAA : 0xBBBBBBBB;
                        Assert.Equal(Expected, Row[Index]);
                    }
                }
            }
        }

        [Fact]
        public void AShortCoverageRowIsRefused()
        {
            Assert.Throws<ArgumentException>(() => TextRows.Cover(new uint[3], new uint[4], 1, 2, false));
        }

        [Fact]
        public void AMaskIsFoundByItsFontStringAndBoxAlone()
        {
            TextMaskCache Cache = new TextMaskCache();
            uint[] Mask = { 1, 0, 1, 0, 0, 1 };
            Cache.Add(new IntPtr(0x1000), "File", 3, 2, 0, 0, Mask);

            Assert.True(Cache.TryGet(new IntPtr(0x1000), new string("File".AsSpan()), 3, 2, 0, 0, out uint[] Found));
            Assert.Same(Mask, Found);

            Assert.False(Cache.TryGet(new IntPtr(0x2000), "File", 3, 2, 0, 0, out Found));
            Assert.Null(Found);
            Assert.False(Cache.TryGet(new IntPtr(0x1000), "file", 3, 2, 0, 0, out _));
            Assert.False(Cache.TryGet(new IntPtr(0x1000), "File\0", 3, 2, 0, 0, out _));
            Assert.False(Cache.TryGet(new IntPtr(0x1000), "File", 2, 3, 0, 0, out _));
            Assert.False(Cache.TryGet(new IntPtr(0x1000), "File", 3, 2, 1, 0, out _));
            Assert.False(Cache.TryGet(new IntPtr(0x1000), "File", 3, 2, 0, -1, out _));
        }

        [Fact]
        public void AFreedFontTakesItsMasksWithIt()
        {
            TextMaskCache Cache = new TextMaskCache();
            Cache.Add(new IntPtr(1), "a", 1, 1, 0, 0, new uint[1]);
            Cache.Add(new IntPtr(1), "b", 1, 1, 0, 0, new uint[1]);
            Cache.Add(new IntPtr(2), "a", 1, 1, 0, 0, new uint[1]);
            Assert.Equal(3, Cache.Count);

            Cache.RemoveFont(new IntPtr(1));
            Cache.RemoveFont(new IntPtr(3));
            Assert.Equal(1, Cache.Count);
            Assert.False(Cache.TryGet(new IntPtr(1), "a", 1, 1, 0, 0, out _));
            Assert.False(Cache.TryGet(new IntPtr(1), "b", 1, 1, 0, 0, out _));
            Assert.True(Cache.TryGet(new IntPtr(2), "a", 1, 1, 0, 0, out _));
        }

        [Fact]
        public void AFullCacheStaysInItsBudget()
        {
            TextMaskCache Cache = new TextMaskCache();
            Cache.Add(new IntPtr(1), "big", TextMaskCache.MaxMaskSamples + 1, 1, 0, 0, new uint[TextMaskCache.MaxMaskSamples + 1]);
            Assert.Equal(0, Cache.Count);

            for (int Round = 0; Round < 3; Round++)
                Cache.Add(new IntPtr(1), "same", 4, 1, 0, 0, new uint[4]);
            Assert.Equal(1, Cache.Count);

            int Most = 0;
            for (int Index = 0; Index < TextMaskCache.MaxMasks * 3; Index++)
            {
                uint[] Mask = new uint[1 + Index % 7];
                Cache.Add(new IntPtr(1 + Index % 5), "s" + Index, Mask.Length, 1, 0, 0, Mask);
                Assert.True(Cache.TryGet(new IntPtr(1 + Index % 5), "s" + Index, Mask.Length, 1, 0, 0, out uint[] Found));
                Assert.Same(Mask, Found);
                Most = Math.Max(Most, Cache.Count);
            }

            Assert.Equal(TextMaskCache.MaxMasks, Most);

            TextMaskCache Wide = new TextMaskCache();
            int Fit = TextMaskCache.MaxSamples / TextMaskCache.MaxMaskSamples;
            for (int Index = 0; Index < Fit * 3; Index++)
            {
                Wide.Add(new IntPtr(9), "w" + Index, TextMaskCache.MaxMaskSamples, 1, 0, 0, new uint[TextMaskCache.MaxMaskSamples]);
                Assert.InRange(Wide.Count, 1, Fit);
            }
        }

        [Fact]
        public void AFullCacheDropsTheMaskUsedLeastRecently()
        {
            TextMaskCache Cache = new TextMaskCache();
            for (int Index = 0; Index < TextMaskCache.MaxMasks; Index++)
                Cache.Add(new IntPtr(1 + Index % 3), "s" + Index, 1, 1, 0, 0, new uint[1]);

            Assert.True(Cache.TryGet(new IntPtr(1), "s0", 1, 1, 0, 0, out _));
            Cache.Add(new IntPtr(7), "new", 1, 1, 0, 0, new uint[1]);

            Assert.Equal(TextMaskCache.MaxMasks, Cache.Count);
            Assert.True(Cache.TryGet(new IntPtr(1), "s0", 1, 1, 0, 0, out _));
            Assert.False(Cache.TryGet(new IntPtr(2), "s1", 1, 1, 0, 0, out _));
            Assert.True(Cache.TryGet(new IntPtr(3), "s2", 1, 1, 0, 0, out _));
            Assert.True(Cache.TryGet(new IntPtr(7), "new", 1, 1, 0, 0, out _));
        }

        [Fact]
        public void AStringCountsAgainstTheBudget()
        {
            TextMaskCache Cache = new TextMaskCache();
            Cache.Add(new IntPtr(1), new string('a', TextMaskCache.MaxMaskSamples + 1), 1, 1, 0, 0, new uint[1]);
            Assert.Equal(0, Cache.Count);

            string Long = new string('a', TextMaskCache.MaxMaskSamples - 8);
            int Fit = TextMaskCache.MaxSamples / (TextMaskCache.MaxMaskSamples / 2);
            for (int Index = 0; Index < Fit * 2; Index++)
            {
                Cache.Add(new IntPtr(1), Long + Index, 1, 1, 0, 0, new uint[1]);
                Assert.InRange(Cache.Count, 1, Fit);
            }

            Cache.Clear();
            Assert.Equal(0, Cache.Count);
            Assert.False(Cache.TryGet(new IntPtr(1), Long + 0, 1, 1, 0, 0, out _));
        }

        [Fact]
        public void GuestFontsOfOneNameShareAHostFontUntilTheLastUseIsGivenBack()
        {
            HostFontPool Pool = new HostFontPool();
            Assert.False(Pool.TryAcquire("a", out IntPtr Missing));
            Assert.Equal(IntPtr.Zero, Missing);

            Pool.Add("a", new IntPtr(100));
            Assert.True(Pool.TryAcquire("a", out IntPtr Shared));
            Assert.Equal(new IntPtr(100), Shared);
            Assert.False(Pool.TryAcquire("A", out _));

            Assert.Equal(IntPtr.Zero, Pool.Release(new IntPtr(100)));
            Assert.Equal(IntPtr.Zero, Pool.Release(new IntPtr(100)));
            Assert.True(Pool.TryAcquire("a", out Shared));
            Assert.Equal(new IntPtr(100), Shared);

            Assert.Equal(IntPtr.Zero, Pool.Release(new IntPtr(100)));
            Assert.Equal(IntPtr.Zero, Pool.Release(new IntPtr(100)));
            Assert.True(Pool.TryAcquire("a", out _));
            Assert.Equal(IntPtr.Zero, Pool.Release(new IntPtr(100)));

            Assert.Equal(new IntPtr(777), Pool.Release(new IntPtr(777)));
        }

        [Fact]
        public void ASecondLoadOfANameIsFreedWhenItsUseIsGivenBack()
        {
            HostFontPool Pool = new HostFontPool();
            Pool.Add("a", new IntPtr(1));
            Pool.Add("a", new IntPtr(2));

            Assert.True(Pool.TryAcquire("a", out IntPtr Shared));
            Assert.Equal(new IntPtr(1), Shared);
            Assert.Equal(new IntPtr(2), Pool.Release(new IntPtr(2)));
            Assert.Equal(new IntPtr(2), Pool.Release(new IntPtr(2)));
            Assert.Equal(IntPtr.Zero, Pool.Release(new IntPtr(1)));
            Assert.Equal(IntPtr.Zero, Pool.Release(new IntPtr(1)));
        }

        [Fact]
        public void TheOldestUnusedFontIsFreedOnceTooManyAreKept()
        {
            HostFontPool Pool = new HostFontPool();
            int Total = HostFontPool.MaxIdle + 5;
            for (int Index = 1; Index <= Total; Index++)
                Pool.Add("f" + Index, new IntPtr(Index));

            List<IntPtr> Freed = new List<IntPtr>();
            for (int Index = 1; Index <= Total; Index++)
            {
                if (Index == 3)
                    continue;

                IntPtr Font = Pool.Release(new IntPtr(Index));
                if (Font != IntPtr.Zero)
                    Freed.Add(Font);
            }

            Assert.Equal(new[] { new IntPtr(1), new IntPtr(2), new IntPtr(4), new IntPtr(5) }, Freed);
            Assert.False(Pool.TryAcquire("f1", out _));
            Assert.True(Pool.TryAcquire("f3", out _));
            Assert.True(Pool.TryAcquire("f6", out IntPtr Kept));
            Assert.Equal(new IntPtr(6), Kept);

            Pool.Add("g", new IntPtr(1000));
            Pool.Add("h", new IntPtr(1001));
            Assert.Equal(IntPtr.Zero, Pool.Release(new IntPtr(1000)));
            Assert.Equal(new IntPtr(7), Pool.Release(new IntPtr(1001)));
            Assert.False(Pool.TryAcquire("f7", out _));
            Assert.True(Pool.TryAcquire("g", out _));
        }

        [Fact]
        public void OnlyUnusedFontsAreTakenBack()
        {
            HostFontPool Pool = new HostFontPool();
            Pool.Add("a", new IntPtr(1));
            Pool.Add("b", new IntPtr(2));
            Pool.Add("c", new IntPtr(3));
            Assert.Equal(IntPtr.Zero, Pool.Release(new IntPtr(1)));
            Assert.Equal(IntPtr.Zero, Pool.Release(new IntPtr(3)));

            List<IntPtr> Taken = new List<IntPtr>();
            while (Pool.TryTakeUnused(out IntPtr Font))
                Taken.Add(Font);

            Taken.Sort((Left, Right) => Left.CompareTo(Right));
            Assert.Equal(new[] { new IntPtr(1), new IntPtr(3) }, Taken);
            Assert.False(Pool.TryAcquire("a", out _));
            Assert.True(Pool.TryAcquire("b", out IntPtr Used));
            Assert.Equal(new IntPtr(2), Used);
            Assert.Equal(IntPtr.Zero, Pool.Release(new IntPtr(2)));
            Assert.Equal(IntPtr.Zero, Pool.Release(new IntPtr(2)));
        }
    }
}
