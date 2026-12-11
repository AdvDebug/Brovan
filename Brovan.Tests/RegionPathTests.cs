using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;

namespace Brovan.Tests
{
    public sealed class RegionPathTests
    {
        private static void ReferenceAnd(List<GdiClipRect> A, List<GdiClipRect> B, List<GdiClipRect> Result)
        {
            Result.Clear();
            foreach (GdiClipRect First in A)
            {
                foreach (GdiClipRect Second in B)
                {
                    GdiClipRect Rect = Win32kHelper.Intersect(First, Second);
                    if (!Win32kHelper.IsEmpty(Rect))
                        Result.Add(Rect);
                }
            }
        }

        private static GdiClipRect RandomRect(Random Source)
        {
            int[] Edges = { int.MinValue, int.MinValue + 1, -1, 0, 1, int.MaxValue - 1, int.MaxValue };
            int Kind = Source.Next(10);
            int Pick() => Kind == 0 ? Edges[Source.Next(Edges.Length)] : Source.Next(-4, 24);

            GdiClipRect Rect = new GdiClipRect { Left = Pick(), Top = Pick(), Right = Pick(), Bottom = Pick() };

            if (Kind >= 3)
            {
                if (Rect.Right < Rect.Left)
                    (Rect.Left, Rect.Right) = (Rect.Right, Rect.Left);
                if (Rect.Bottom < Rect.Top)
                    (Rect.Top, Rect.Bottom) = (Rect.Bottom, Rect.Top);
            }

            return Rect;
        }

        private static List<GdiClipRect> RandomRegion(Random Source, bool Raw, int Most)
        {
            List<GdiClipRect> Rects = new();
            int Count = Source.Next(0, Most + 1);
            for (int i = 0; i < Count; i++)
            {
                GdiClipRect Rect = RandomRect(Source);
                if (Raw)
                {
                    Rects.Add(Rect);
                    continue;
                }

                if (Win32kHelper.IsEmpty(Rect))
                    continue;

                Win32kHelper.SubtractRect(Rects, Rect);
                Rects.Add(Rect);
            }

            return Rects;
        }

        private static void AssertSame(List<GdiClipRect> Expected, List<GdiClipRect> Actual)
        {
            Assert.True(MemoryMarshal.AsBytes(CollectionsMarshal.AsSpan(Expected)).SequenceEqual(MemoryMarshal.AsBytes(CollectionsMarshal.AsSpan(Actual))));
            Assert.Equal(Win32kHelper.GetRegionType(Expected), Win32kHelper.GetRegionType(Actual));
            Win32kHelper.GetRegionBounds(Expected, out GdiClipRect ExpectedBounds);
            Win32kHelper.GetRegionBounds(Actual, out GdiClipRect ActualBounds);
            Assert.Equal(ExpectedBounds, ActualBounds);
        }

        [Fact]
        public void AndMatchesReferenceOnRandomRegions()
        {
            Random Source = new Random(20261211);
            List<GdiClipRect> Expected = new();
            List<GdiClipRect> Actual = new();
            for (int Round = 0; Round < 60000; Round++)
            {
                bool Raw = Round % 4 == 0;
                int Most = Round % 50 == 0 ? 40 : 6;
                List<GdiClipRect> A = RandomRegion(Source, Raw, Most);
                List<GdiClipRect> B = RandomRegion(Source, Raw, Most);

                // What the result list held before is dropped.
                Actual.Add(default);
                ReferenceAnd(A, B, Expected);
                Assert.True(Win32kHelper.CombineRegions(A, B, Win32kHelper.RgnAnd, Actual));
                AssertSame(Expected, Actual);
            }
        }

        [Fact]
        public void AndHandlesEmptyTouchingNestedAndFarRectangles()
        {
            GdiClipRect Outer = new GdiClipRect { Left = 0, Top = 0, Right = 100, Bottom = 100 };
            GdiClipRect Inner = new GdiClipRect { Left = 10, Top = 20, Right = 30, Bottom = 40 };
            GdiClipRect RightOf = new GdiClipRect { Left = 100, Top = 0, Right = 200, Bottom = 100 };
            GdiClipRect Below = new GdiClipRect { Left = 0, Top = 100, Right = 100, Bottom = 200 };
            GdiClipRect Far = new GdiClipRect { Left = int.MaxValue - 5, Top = int.MinValue, Right = int.MaxValue, Bottom = int.MinValue + 5 };
            GdiClipRect Line = new GdiClipRect { Left = 50, Top = 50, Right = 50, Bottom = 60 };
            GdiClipRect Inverted = new GdiClipRect { Left = 60, Top = 60, Right = 40, Bottom = 40 };
            GdiClipRect Across = new GdiClipRect { Left = -50, Top = 30, Right = 150, Bottom = 35 };

            List<GdiClipRect> Expected = new();
            List<GdiClipRect> Actual = new();
            GdiClipRect[] All = { Outer, Inner, RightOf, Below, Far, Line, Inverted, Across, default };
            foreach (GdiClipRect First in All)
            {
                foreach (GdiClipRect Second in All)
                {
                    List<GdiClipRect> A = new() { First, RightOf };
                    List<GdiClipRect> B = new() { Second, Below, Inner };
                    ReferenceAnd(A, B, Expected);
                    Assert.True(Win32kHelper.CombineRegions(A, B, Win32kHelper.RgnAnd, Actual));
                    AssertSame(Expected, Actual);
                }
            }

            List<GdiClipRect> None = new();
            Assert.True(Win32kHelper.CombineRegions(None, new List<GdiClipRect> { Outer }, Win32kHelper.RgnAnd, Actual));
            Assert.Empty(Actual);
            Assert.True(Win32kHelper.CombineRegions(new List<GdiClipRect> { Outer }, None, Win32kHelper.RgnAnd, Actual));
            Assert.Empty(Actual);

            Assert.True(Win32kHelper.CombineRegions(new List<GdiClipRect> { Outer }, new List<GdiClipRect> { Inner }, Win32kHelper.RgnAnd, Actual));
            Assert.Equal(new[] { Inner }, Actual);
            Assert.Equal(Win32kHelper.RegionSimple, Win32kHelper.GetRegionType(Actual));

            Assert.True(Win32kHelper.CombineRegions(new List<GdiClipRect> { Outer }, new List<GdiClipRect> { RightOf, Below }, Win32kHelper.RgnAnd, Actual));
            Assert.Empty(Actual);
            Assert.Equal(Win32kHelper.RegionNull, Win32kHelper.GetRegionType(Actual));
        }
    }
}
