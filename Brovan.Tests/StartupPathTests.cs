using System.Runtime.InteropServices;
using Brovan.Core.Emulation;
using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Helpers;
using Xunit;

namespace Brovan.Tests
{
    public sealed class StartupPathTests
    {
        private static ulong RangeEnd(ulong Address, ulong Size) => Address > ulong.MaxValue - Size ? ulong.MaxValue : Address + Size;

        private static bool ReferenceCanMerge(MemoryRegion Left, MemoryRegion Right)
        {
            return RangeEnd(Left.BaseAddress, Left.Size) == Right.BaseAddress &&
                   Left.AllocationBase == Right.AllocationBase &&
                   Left.AllocationProtect == Right.AllocationProtect &&
                   Left.Protect == Right.Protect &&
                   Left.IsReserved == Right.IsReserved &&
                   Left.IsCommitted == Right.IsCommitted &&
                   Left.IsReset == Right.IsReset &&
                   Left.IsSecured == Right.IsSecured &&
                   Left.IsNoChange == Right.IsNoChange &&
                   Left.IsWriteWatch == Right.IsWriteWatch &&
                   Left.IsPlaceholder == Right.IsPlaceholder &&
                   Left.FromPlaceholder == Right.FromPlaceholder &&
                   Left.Protections == Right.Protections &&
                   Left.InitialProtections == Right.InitialProtections &&
                   Left.SpecialProtections == Right.SpecialProtections &&
                   Left.Flags == Right.Flags;
        }

        private static int ReferenceMergeWindow(Span<MemoryRegion> Regions, int First, int Last)
        {
            int Write = First;
            for (int Read = First + 1; Read <= Last; Read++)
            {
                MemoryRegion Current = Regions[Write];
                MemoryRegion Next = Regions[Read];

                if (ReferenceCanMerge(Current, Next))
                {
                    Current.Size += Next.Size;
                    Current.RequestedSize = Current.Size;
                    Regions[Write] = Current;
                    continue;
                }

                Write++;
                if (Write != Read)
                    Regions[Write] = Next;
            }

            return Write;
        }

        private static MemoryRegion RandomRegion(Random R, MemoryRegion Previous, bool First)
        {
            MemoryRegion Region = default;
            ulong PreviousEnd = Previous.BaseAddress + Previous.Size;
            int Kind = R.Next(10);
            Region.BaseAddress = First ? (ulong)R.Next(1, 16) << 12
                : Kind < 7 ? PreviousEnd
                : Kind < 9 ? PreviousEnd + 0x1000
                : PreviousEnd - (Previous.Size != 0 ? 0x1000u : 0u);
            Region.Size = R.Next(20) == 0 ? 0 : (ulong)R.Next(1, 4) << 12;
            if (R.Next(200) == 0)
            {
                Region.BaseAddress = ulong.MaxValue - 0x2000;
                Region.Size = (ulong)R.Next(1, 5) << 12;
            }

            if (R.Next(200) == 0)
                Region.BaseAddress = ulong.MaxValue;

            Region.RequestedSize = (ulong)R.Next(0, 3) << 12;
            Region.AllocationBase = R.Next(8) == 0 ? 0x20000u : 0x10000u;
            Region.AllocationProtect = R.Next(12) == 0 ? 2u : 4u;
            Region.Protect = R.Next(12) == 0 ? 0x104u : 4u;
            Region.IsReserved = R.Next(14) != 0;
            Region.IsCommitted = R.Next(14) != 0;
            Region.IsReset = R.Next(16) == 0;
            Region.IsSecured = R.Next(16) == 0;
            Region.IsNoChange = R.Next(16) == 0;
            Region.IsWriteWatch = R.Next(16) == 0;
            Region.IsPlaceholder = R.Next(16) == 0;
            Region.FromPlaceholder = R.Next(16) == 0;
            Region.InitialProtections = R.Next(14) == 0 ? MemoryProtection.Read : MemoryProtection.ReadWrite;
            Region.Protections = R.Next(14) == 0 ? MemoryProtection.Read : MemoryProtection.ReadWrite;
            Region.SpecialProtections = R.Next(14) == 0 ? SpecialProtections.Guard : SpecialProtections.None;
            Region.Flags = R.Next(14) == 0 ? AllocationType.Reserved : AllocationType.Commited;
            Region.PoisonedMemory = ((ulong)R.Next(3), (ulong)R.Next(3));
            return Region;
        }

        private static MemoryRegion Sample()
        {
            return new MemoryRegion
            {
                BaseAddress = 0x10000,
                Size = 0x3000,
                RequestedSize = 0x3000,
                AllocationBase = 0x10000,
                AllocationProtect = 4,
                Protect = 4,
                IsReserved = true,
                IsCommitted = true,
                InitialProtections = MemoryProtection.ReadWrite,
                Protections = MemoryProtection.ReadWrite,
                Flags = AllocationType.Commited,
            };
        }

        [Fact]
        public void MergeWindowMatchesTheCopyingMergeOnRandomLists()
        {
            Random R = new Random(20261211);
            long Merged = 0;
            for (int Round = 0; Round < 60000; Round++)
            {
                int Count = Round < 600 ? Round % 6 : R.Next(0, 40);
                MemoryRegion[] Expected = new MemoryRegion[Count];
                for (int i = 0; i < Count; i++)
                    Expected[i] = RandomRegion(R, i > 0 ? Expected[i - 1] : default, i == 0);

                MemoryRegion[] Actual = (MemoryRegion[])Expected.Clone();

                int First = Count == 0 ? 0 : R.Next(0, Count);
                int Last = Count == 0 ? -1 : R.Next(4) == 0 ? Count - 1 : R.Next(Math.Max(First - 1, 0), Count);
                if (R.Next(4) == 0)
                {
                    First = 0;
                    Last = Count - 1;
                }

                int ExpectedKept = ReferenceMergeWindow(Expected, First, Last);
                int ActualKept = RegionMerge.MergeWindow(Actual, First, Last);

                Assert.Equal(ExpectedKept, ActualKept);
                Assert.True(MemoryMarshal.AsBytes(Expected.AsSpan()).SequenceEqual(MemoryMarshal.AsBytes(Actual.AsSpan())),
                    $"Round {Round}: lists differ after a merge of {First}..{Last} in {Count} regions.");
                if (Last > First)
                    Merged += Last - ExpectedKept;
            }

            Assert.True(Merged > 10000, $"Only {Merged} merges.");
        }

        [Fact]
        public void CanMergeSeesEachFieldTheCopyingCompareSaw()
        {
            MemoryRegion Left = Sample();
            MemoryRegion Right = Sample();
            Right.BaseAddress = Left.BaseAddress + Left.Size;
            Assert.True(RegionMerge.CanMerge(in Left, in Right));

            MemoryRegion[] Changed = new MemoryRegion[17];
            for (int i = 0; i < Changed.Length; i++)
                Changed[i] = Right;

            Changed[0].BaseAddress += 0x1000;
            Changed[1].AllocationBase = 0x20000;
            Changed[2].AllocationProtect = 2;
            Changed[3].Protect = 2;
            Changed[4].IsReserved = !Right.IsReserved;
            Changed[5].IsCommitted = !Right.IsCommitted;
            Changed[6].IsReset = !Right.IsReset;
            Changed[7].IsSecured = !Right.IsSecured;
            Changed[8].IsNoChange = !Right.IsNoChange;
            Changed[9].IsWriteWatch = !Right.IsWriteWatch;
            Changed[10].IsPlaceholder = !Right.IsPlaceholder;
            Changed[11].FromPlaceholder = !Right.FromPlaceholder;
            Changed[12].Protections = MemoryProtection.Read;
            Changed[13].InitialProtections = MemoryProtection.Read;
            Changed[14].SpecialProtections = SpecialProtections.Guard;
            Changed[15].Flags = AllocationType.Reserved;
            Changed[16].BaseAddress -= 0x1000;

            foreach (MemoryRegion Other in Changed)
            {
                Assert.False(RegionMerge.CanMerge(in Left, in Other));
                Assert.Equal(ReferenceCanMerge(Left, Other), RegionMerge.CanMerge(in Left, in Other));
            }

            MemoryRegion Loose = Right;
            Loose.Size = 0x9000;
            Loose.RequestedSize = 0x123;
            Loose.PoisonedMemory = (1, 2);
            Assert.True(RegionMerge.CanMerge(in Left, in Loose));

            MemoryRegion Top = Sample();
            Top.BaseAddress = ulong.MaxValue - 0xFFF;
            Top.Size = 0x2000;
            MemoryRegion AtTop = Sample();
            AtTop.BaseAddress = ulong.MaxValue;
            Assert.True(RegionMerge.CanMerge(in Top, in AtTop));
            Assert.Equal(ReferenceCanMerge(Top, AtTop), RegionMerge.CanMerge(in Top, in AtTop));
        }

        [Fact]
        public void MergeWindowLeavesEntriesOutsideTheWindowAlone()
        {
            MemoryRegion[] Regions = new MemoryRegion[6];
            for (int i = 0; i < Regions.Length; i++)
            {
                Regions[i] = Sample();
                Regions[i].BaseAddress = 0x10000 + (ulong)i * 0x3000;
            }

            MemoryRegion[] Before = (MemoryRegion[])Regions.Clone();
            int Kept = RegionMerge.MergeWindow(Regions, 2, 4);

            Assert.Equal(2, Kept);
            Assert.Equal(0x9000ul, Regions[2].Size);
            Assert.Equal(0x9000ul, Regions[2].RequestedSize);
            Assert.Equal(Before[2].BaseAddress, Regions[2].BaseAddress);
            foreach (int Index in new[] { 0, 1, 5 })
                Assert.True(MemoryMarshal.AsBytes(Before.AsSpan(Index, 1)).SequenceEqual(MemoryMarshal.AsBytes(Regions.AsSpan(Index, 1))));

            Assert.Equal(3, RegionMerge.MergeWindow(Regions, 3, 3));
            Assert.Equal(0, RegionMerge.MergeWindow(Span<MemoryRegion>.Empty, 0, -1));
        }

        private static List<MemoryRegion> RandomRegions(Random R, int Count)
        {
            List<MemoryRegion> Items = new List<MemoryRegion>(Count);
            for (int i = 0; i < Count; i++)
            {
                Items.Add(new MemoryRegion
                {
                    BaseAddress = (ulong)R.NextInt64(),
                    Size = (ulong)R.Next(),
                    Protect = (uint)R.Next(),
                    IsReserved = R.Next(2) == 0,
                    PoisonedMemory = ((ulong)R.Next(), 1),
                });
            }

            return Items;
        }

        [Fact]
        public void ReplaceRangeMatchesRemoveThenInsert()
        {
            Random R = new Random(77);
            AddressSpace ExpectedSpace = new AddressSpace();
            AddressSpace ActualSpace = new AddressSpace();
            int Refused = 0;

            for (int Round = 0; Round < 100000; Round++)
            {
                if (R.Next(20000) == 0)
                {
                    ExpectedSpace = new AddressSpace();
                    ActualSpace = new AddressSpace();
                }

                using AddressSpace.Window ExpectedChange = ExpectedSpace.Change();
                using AddressSpace.Window ActualChange = ActualSpace.Change();
                RegionList<MemoryRegion> Expected = ExpectedSpace.Regions;
                RegionList<MemoryRegion> Actual = ActualSpace.Regions;

                int Count = Expected.Count;
                int Index = R.Next(40) == 0 ? R.Next(-2, Count + 3) : R.Next(0, Count + 1);
                int Remove = R.Next(40) == 0 ? R.Next(-1, Count + 3) : Math.Min(R.Next(0, 5), Count - Math.Min(Index, Count));
                int Add = Count > 700 ? R.Next(0, 2) : R.Next(0, 5);
                if (R.Next(300) == 0)
                    Add = R.Next(0, 200);

                List<MemoryRegion> Items = RandomRegions(R, Add);
                bool ExpectedThrew = false;
                bool ActualThrew = false;
                try
                {
                    Expected.RemoveRange(Index, Remove);
                    Expected.InsertRange(Index, Items);
                }
                catch (ArgumentOutOfRangeException)
                {
                    ExpectedThrew = true;
                }

                try
                {
                    Actual.ReplaceRange(Index, Remove, Items);
                }
                catch (ArgumentOutOfRangeException)
                {
                    ActualThrew = true;
                }

                if (ExpectedThrew)
                    Refused++;

                Assert.Equal(ExpectedThrew, ActualThrew);
                Assert.Equal(Expected.Count, Actual.Count);
                Assert.True(MemoryMarshal.AsBytes(Expected.AsSpan()).SequenceEqual(MemoryMarshal.AsBytes(Actual.AsSpan())),
                    $"Round {Round}: lists differ after replacing {Remove} at {Index} with {Add}.");
                Assert.True(MemoryMarshal.AsBytes(Expected.Snapshot).SequenceEqual(MemoryMarshal.AsBytes(Actual.Snapshot)));
            }

            Assert.True(Refused > 100, $"Only {Refused} refused splices.");
        }

        [Fact]
        public void ReplaceRangeClearsTheSlotsItFrees()
        {
            AddressSpace Space = new AddressSpace();
            using AddressSpace.Window Changing = Space.Change();
            RegionList<MemoryRegion> Regions = Space.Regions;
            Regions.InsertRange(0, RandomRegions(new Random(3), 10));
            MemoryRegion[] Before = Regions.AsSpan().ToArray();

            List<MemoryRegion> One = RandomRegions(new Random(4), 1);
            Regions.ReplaceRange(2, 5, One);
            Assert.Equal(6, Regions.Count);
            Assert.Equal(Before[1].BaseAddress, Regions[1].BaseAddress);
            Assert.Equal(One[0].BaseAddress, Regions[2].BaseAddress);
            Assert.Equal(Before[7].BaseAddress, Regions[3].BaseAddress);
            Assert.Equal(Before[9].BaseAddress, Regions[5].BaseAddress);

            Regions.ReplaceRange(0, 1, One);
            Assert.Equal(6, Regions.Count);
            Assert.Equal(One[0].BaseAddress, Regions[0].BaseAddress);
            Assert.Equal(Before[9].BaseAddress, Regions[5].BaseAddress);

            Regions.ReplaceRange(6, 0, new List<MemoryRegion>());
            Assert.Equal(6, Regions.Count);
            Assert.Throws<ArgumentOutOfRangeException>(() => Space.Regions.ReplaceRange(6, 1, new List<MemoryRegion>()));
            Assert.Equal(6, Regions.Count);
        }

        private static BinaryHelpers.BinaryFunction[] RandomExports(Random R, int Count)
        {
            string[] Stems = { "NtQueryInformation", "RtlAllocate", "ZwCreate", "LdrGetProcedure", "CreateFile", "?get@Thing@@QEAA", "Vk" };
            BinaryHelpers.BinaryFunction[] Table = new BinaryHelpers.BinaryFunction[Count];
            for (int i = 0; i < Count; i++)
            {
                int Kind = R.Next(100);
                Table[i].Address = Kind < 6 && i > 0 ? Table[R.Next(i)].Address : 0x1000 + (ulong)i * 0x40 + (ulong)R.Next(16);
                Table[i].FunctionName = Kind >= 97 ? null
                    : Kind >= 94 ? string.Empty
                    : Kind >= 90 && i > 0 ? (R.Next(2) == 0 ? Table[R.Next(i)].FunctionName?.ToUpperInvariant() : Table[R.Next(i)].FunctionName)
                    : Stems[R.Next(Stems.Length)] + i + (R.Next(2) == 0 ? "W" : "Ex");
            }

            return Table;
        }

        [Fact]
        public void ModuleExportsMatchTheLoopTheyReplaced()
        {
            Random R = new Random(4242);
            for (int Round = 0; Round < 1500; Round++)
            {
                BinaryHelpers.BinaryFunction[] Table = RandomExports(R, Round < 40 ? Round : R.Next(0, 3000));

                Dictionary<ulong, string> ExpectedExports = new Dictionary<ulong, string>();
                Dictionary<string, ulong> ExpectedByName = new Dictionary<string, ulong>(StringComparer.OrdinalIgnoreCase);
                foreach (BinaryHelpers.BinaryFunction Export in Table)
                {
                    if (!ExpectedExports.TryGetValue(Export.Address, out _))
                        ExpectedExports.Add(Export.Address, Export.FunctionName);

                    if (!string.IsNullOrEmpty(Export.FunctionName))
                        ExpectedByName[Export.FunctionName] = Export.Address;
                }

                Dictionary<ulong, string> Exports = new Dictionary<ulong, string>();
                Dictionary<string, ulong> ByName = new Dictionary<string, ulong>(StringComparer.OrdinalIgnoreCase);
                ModuleExports.Fill(Table, Exports, ByName);

                Assert.Equal(ExpectedExports.Count, Exports.Count);
                Assert.Equal(ExpectedByName.Count, ByName.Count);
                Assert.True(ExpectedExports.Zip(Exports).All(P => P.First.Key == P.Second.Key && ReferenceEquals(P.First.Value, P.Second.Value)), $"Round {Round}: exports differ.");
                Assert.True(ExpectedByName.Zip(ByName).All(P => ReferenceEquals(P.First.Key, P.Second.Key) && P.First.Value == P.Second.Value), $"Round {Round}: names differ.");
            }
        }

        [Fact]
        public void ModuleExportsKeepTheFirstNameOfAnAddressAndTheLastAddressOfAName()
        {
            BinaryHelpers.BinaryFunction[] Table =
            {
                new BinaryHelpers.BinaryFunction { Address = 0x100, FunctionName = "First" },
                new BinaryHelpers.BinaryFunction { Address = 0x100, FunctionName = "Alias" },
                new BinaryHelpers.BinaryFunction { Address = 0x200, FunctionName = "FIRST" },
                new BinaryHelpers.BinaryFunction { Address = 0x300, FunctionName = null },
                new BinaryHelpers.BinaryFunction { Address = 0x400, FunctionName = string.Empty },
            };

            Dictionary<ulong, string> Exports = new Dictionary<ulong, string>();
            Dictionary<string, ulong> ByName = new Dictionary<string, ulong>(StringComparer.OrdinalIgnoreCase);
            ModuleExports.Fill(Table, Exports, ByName);

            Assert.Equal(4, Exports.Count);
            Assert.Equal("First", Exports[0x100]);
            Assert.Null(Exports[0x300]);
            Assert.Equal(2, ByName.Count);
            Assert.Equal(0x200ul, ByName["first"]);
            Assert.Equal("First", ByName.Keys.First());
            Assert.Equal(0x100ul, ByName["alias"]);

            Assert.Throws<NullReferenceException>(() => ModuleExports.Fill(null, Exports, ByName));
            Assert.Equal(4, Exports.Count);
            Assert.Equal(2, ByName.Count);

            ModuleExports.Fill(Array.Empty<BinaryHelpers.BinaryFunction>(), Exports, ByName);
            Assert.Equal(4, Exports.Count);
        }
    }
}
