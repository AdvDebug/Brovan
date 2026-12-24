using Brovan.Core.Emulation;
using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class CorePathTests
    {
        private sealed class Named : IHandleObject
        {
            public string Name;
            public int Asked;

            public string ObjectId
            {
                get
                {
                    Asked++;
                    return Name;
                }
            }

            public HandleType ObjectType => HandleType.FileHandle;
        }

        private sealed class ReferenceTable
        {
            public readonly Dictionary<ulong, HandleEntry> Table = new();
            public readonly Dictionary<string, List<ulong>> Index = new();

            public void Insert(ulong Handle, IHandleObject Object)
            {
                Table[Handle] = new HandleEntry { Object = Object };
                if (!Index.TryGetValue(Object.ObjectId, out List<ulong> Handles))
                {
                    Handles = new List<ulong>();
                    Index[Object.ObjectId] = Handles;
                }

                Handles.Add(Handle);
            }

            private bool Has(IHandleObject Object)
            {
                if (Object == null || !Index.TryGetValue(Object.ObjectId, out List<ulong> Handles))
                    return false;

                for (int i = 0; i < Handles.Count; i++)
                {
                    if (Table.TryGetValue(Handles[i], out HandleEntry Entry) && ReferenceEquals(Entry.Object, Object))
                        return true;
                }

                return false;
            }

            public bool Remove(ulong Key, IHandleObject Object)
            {
                Table.Remove(Key);
                if (Index.TryGetValue(Object.ObjectId, out List<ulong> Handles))
                {
                    Handles.Remove(Key);
                    if (Handles.Count == 0)
                        Index.Remove(Object.ObjectId);
                }

                return !Has(Object);
            }
        }

        private static void AssertSameIndex(Dictionary<string, List<ulong>> Expected, Dictionary<string, List<ulong>> Actual)
        {
            Assert.Equal(Expected.Count, Actual.Count);
            foreach (KeyValuePair<string, List<ulong>> Pair in Expected)
            {
                Assert.True(Actual.TryGetValue(Pair.Key, out List<ulong> Handles));
                Assert.Equal(Pair.Value, Handles);
            }
        }

        [Fact]
        public void HandleIndexMatchesTheOldIndexOnRandomOperations()
        {
            Random Rng = new Random(71);
            for (int Round = 0; Round < 100; Round++)
            {
                ReferenceTable Old = new ReferenceTable();
                Dictionary<ulong, HandleEntry> Table = new();
                Dictionary<string, List<ulong>> Index = new();

                List<Named> Objects = new();
                for (int i = 0; i < 10; i++)
                    Objects.Add(new Named { Name = i < 4 ? "Shared" : "Object" + (i % 5) });

                List<(ulong Handle, Named Object)> Live = new();
                ulong Next = 0x40;
                for (int Step = 0; Step < 300; Step++)
                {
                    if (Live.Count == 0 || Rng.Next(100) < 55)
                    {
                        Named Object = Objects[Rng.Next(Objects.Count)];
                        Old.Insert(Next, Object);
                        Table[Next] = new HandleEntry { Object = Object };
                        HandleIndex.Add(Index, Object.ObjectId, Next);
                        Live.Add((Next, Object));
                        Next += 4;
                    }
                    else
                    {
                        int At = Rng.Next(Live.Count);
                        (ulong Handle, Named Object) = Live[At];
                        Live.RemoveAt(At);

                        Named Closing = Rng.Next(100) < 10 ? Objects[Rng.Next(Objects.Count)] : Object;
                        bool Expected = Old.Remove(Handle, Closing);
                        Table.Remove(Handle);
                        Assert.Equal(Expected, HandleIndex.Remove(Index, Table, Closing, Closing.ObjectId, Handle));
                    }

                    AssertSameIndex(Old.Index, Index);
                }
            }
        }

        [Fact]
        public void HandleIndexReportsTheLastHandle()
        {
            Dictionary<ulong, HandleEntry> Table = new();
            Dictionary<string, List<ulong>> Index = new();
            Named First = new Named { Name = "Same" };
            Named Second = new Named { Name = "Same" };

            Table[0x40] = new HandleEntry { Object = First };
            HandleIndex.Add(Index, "Same", 0x40);
            Table[0x44] = new HandleEntry { Object = First };
            HandleIndex.Add(Index, "Same", 0x44);
            Table[0x48] = new HandleEntry { Object = Second };
            HandleIndex.Add(Index, "Same", 0x48);

            Table.Remove(0x40);
            Assert.False(HandleIndex.Remove(Index, Table, First, "Same", 0x40));

            Table.Remove(0x44);
            Assert.True(HandleIndex.Remove(Index, Table, First, "Same", 0x44));
            Assert.Equal(new List<ulong> { 0x48 }, Index["Same"]);

            Table.Remove(0x48);
            Assert.True(HandleIndex.Remove(Index, Table, Second, "Same", 0x48));
            Assert.Empty(Index);

            Assert.True(HandleIndex.Remove(Index, Table, Second, "Missing", 0x4C));
        }

        [Fact]
        public void FileObjectIdFollowsItsOpenId()
        {
            WinFile File = new WinFile();
            string First = File.ObjectId;
            Assert.Equal($"FILE_{File.OpenId}", First);
            Assert.Same(First, File.ObjectId);

            File.OpenId = new string('a', File.OpenId.Length);
            Assert.Equal($"FILE_{File.OpenId}", File.ObjectId);
            File.OpenId = "FILE_";
            Assert.Equal("FILE_FILE_", File.ObjectId);
            File.OpenId = "";
            Assert.Equal("FILE_", File.ObjectId);
            File.OpenId = null;
            Assert.Equal("FILE_", File.ObjectId);
            File.OpenId = "x";
            Assert.Equal("FILE_x", File.ObjectId);
        }

        private sealed class BaseOrder : IComparer<MemoryRegion>
        {
            public int Compare(MemoryRegion x, MemoryRegion y)
            {
                if (x.BaseAddress < y.BaseAddress) return -1;
                if (x.BaseAddress > y.BaseAddress) return 1;
                return 0;
            }
        }

        [Fact]
        public void RegionSearchFindsWhatArrayBinarySearchFinds()
        {
            Random Rng = new Random(9);
            BaseOrder Order = new BaseOrder();
            for (int Round = 0; Round < 400; Round++)
            {
                int Count = Round < 40 ? Round / 4 : Rng.Next(1, 300);
                MemoryRegion[] Regions = new MemoryRegion[Count + 8];
                ulong Base = 0x10000;
                for (int i = 0; i < Count; i++)
                {
                    if (i == 0 || Rng.Next(100) >= 25)
                        Base += 0x1000UL * (ulong)Rng.Next(1, 4);
                    Regions[i] = new MemoryRegion { BaseAddress = Base, Size = (ulong)i };
                }

                for (ulong Probe = 0xF000; Probe <= Base + 0x2000; Probe += 0x800)
                {
                    int Expected = Array.BinarySearch(Regions, 0, Count, new MemoryRegion { BaseAddress = Probe }, Order);
                    Assert.Equal(Expected, RegionSearch.ByBase(Regions.AsSpan(0, Count), Probe));
                }

                Assert.Equal(Array.BinarySearch(Regions, 0, Count, new MemoryRegion { BaseAddress = ulong.MaxValue }, Order),
                    RegionSearch.ByBase(Regions.AsSpan(0, Count), ulong.MaxValue));
                Assert.Equal(Array.BinarySearch(Regions, 0, Count, default(MemoryRegion), Order), RegionSearch.ByBase(Regions.AsSpan(0, Count), 0));
            }
        }

        private static object OtherValue(Type Type, object Current)
        {
            if (Type == typeof(bool)) return !(bool)Current;
            if (Type == typeof(ulong)) return (ulong)Current + 0x1000;
            if (Type == typeof(uint)) return (uint)Current + 4;
            if (Type.IsEnum) return Enum.ToObject(Type, Convert.ToInt64(Current) ^ 2);
            if (Type == typeof(ValueTuple<ulong, ulong>)) return ((ulong, ulong))Current is var (A, B) ? (A, B + 1) : default;
            throw new InvalidOperationException($"MemoryRegion has a {Type.Name} field that MemoryRegion.Equals and this test do not know.");
        }

        [Fact]
        public void RegionEqualsComparesEveryField()
        {
            MemoryRegion Region = new MemoryRegion
            {
                BaseAddress = 0x7FF0_0000_0000,
                Size = 0x3000,
                RequestedSize = 0x2800,
                AllocationBase = 0x7FF0_0000_0000,
                AllocationProtect = 4,
                Protect = 2,
                IsReserved = true,
                IsCommitted = true,
                InitialProtections = MemoryProtection.ReadWrite,
                Protections = MemoryProtection.Read,
                Flags = AllocationType.Commited,
                PoisonedMemory = (0x7FF0_0000_2800, 0x7FF0_0000_3000),
            };

            MemoryRegion Copy = Region;
            Assert.True(Region.Equals(Copy));
            Assert.True(Region.Equals((object)Copy));
            Assert.True(default(MemoryRegion).Equals(default(MemoryRegion)));

            // A field added to MemoryRegion goes into MemoryRegion.Equals.
            System.Reflection.FieldInfo[] Fields = typeof(MemoryRegion).GetFields(System.Reflection.BindingFlags.Instance
                | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic);
            Assert.Equal(18, Fields.Length);
            foreach (System.Reflection.FieldInfo Field in Fields)
            {
                foreach (MemoryRegion Start in new[] { Region, default })
                {
                    object Boxed = Start;
                    Field.SetValue(Boxed, OtherValue(Field.FieldType, Field.GetValue(Boxed)));
                    MemoryRegion Changed = (MemoryRegion)Boxed;
                    MemoryRegion From = Start;
                    Assert.False(From.Equals((object)Changed), Field.Name);
                    Assert.False(From.Equals(Changed), Field.Name);
                    Assert.False(Changed.Equals(From), Field.Name);
                }
            }

            MemoryRegion Poisoned = Region;
            Poisoned.PoisonedMemory = (Region.PoisonedMemory.Item1 + 1, Region.PoisonedMemory.Item2);
            Assert.False(Region.Equals(Poisoned));
        }

        [Fact]
        public void OnlyFailuresInARowTurnPopulateOff()
        {
            PopulateState State = new PopulateState(true);
            for (int i = 0; i < 40; i++)
            {
                for (int Failure = 0; Failure < 7; Failure++)
                    State.Failed("Test", 0x1000, 0x10000, "a failure");
                Assert.False(State.IsOff);
                State.Succeeded();
            }

            for (int Failure = 0; Failure < 8; Failure++)
                State.Failed("Test", 0x1000, 0x10000, "a failure");
            Assert.True(State.IsOff);
            State.Failed("Test", 0x1000, 0x10000, "a failure");
            Assert.True(State.IsOff);
            Assert.True(new PopulateState(false).IsOff);
        }

        public struct PlainPair
        {
            public uint First;
            public ulong Second;
        }

        [Fact]
        public void StructSizesComeFromTheGeneratedSerializerOrTheLayout()
        {
            Assert.Equal(16, Brovan.Core.Emulation.OS.StructSerializer.GetStructSize<UNICODE_STRING64>(true));
            Assert.Equal(8, Brovan.Core.Emulation.OS.StructSerializer.GetStructSize<UNICODE_STRING>(false));
            Assert.Equal(48, Brovan.Core.Emulation.OS.StructSerializer.GetStructSize<OBJECT_ATTRIBUTES64>(true));

            Type Direct = typeof(Brovan.Core.Emulation.OS.StructSerializer).GetNestedType("Direct`1", System.Reflection.BindingFlags.NonPublic);
            Assert.NotNull(Direct);
            foreach (string Name in new[] { "Write", "ParseAddr", "ParseBytes", "SizeBool", "SizeEmulator" })
            {
                Assert.NotNull(Direct.MakeGenericType(typeof(UNICODE_STRING64)).GetField(Name).GetValue(null));
                Assert.NotNull(Direct.MakeGenericType(typeof(OBJECT_ATTRIBUTES64)).GetField(Name).GetValue(null));
                Assert.Null(Direct.MakeGenericType(typeof(PlainPair)).GetField(Name).GetValue(null));
            }

            int Plain = Brovan.Core.Emulation.OS.StructSerializer.GetStructSize<PlainPair>(true);
            Assert.True(Plain >= 12);
            Assert.Equal(Plain, Brovan.Core.Emulation.OS.StructSerializer.GetStructSize<PlainPair>(true));
        }

        [Fact]
        public void HostRunCheckNeedsTheMapOnlyPastTheFirstPage()
        {
            GuestPageMap Map = new GuestPageMap(1UL << 36);
            GuestPage First = new GuestPage { HostPage = (IntPtr)0x10000, OwnedBacking = (IntPtr)0x10000 };
            const ulong Page = 0x7000;
            foreach (ulong Start in new ulong[] { Page, Page + 1, Page + 0xFF8, Page + 0xFFF })
            {
                for (ulong Size = 1; Start + Size <= Page + 0x1000; Size += Size < 16 ? 1UL : 0x3F7UL)
                    Assert.True(Map.ContinuesHostRun(Page, First, Start + Size));
            }

            Assert.True(Map.ContinuesHostRun(Page, First, Page + 0x1000));
            Assert.False(Map.ContinuesHostRun(Page, First, Page + 0x1001));

            Map.Set(Page + 0x1000, new GuestPage { HostPage = (IntPtr)0x11000, OwnedBacking = (IntPtr)0x10000 });
            Assert.True(Map.ContinuesHostRun(Page, First, Page + 0x1001));
            Assert.True(Map.ContinuesHostRun(Page, First, Page + 0x2000));
            Assert.False(Map.ContinuesHostRun(Page, First, Page + 0x2001));
            Map.Set(Page + 0x1000, new GuestPage { HostPage = (IntPtr)0x13000, OwnedBacking = (IntPtr)0x10000 });
            Assert.False(Map.ContinuesHostRun(Page, First, Page + 0x1001));
        }

        [Fact]
        public void GuestPageKeepsEveryPermissionThroughAChange()
        {
            for (GuestPagePermission Permission = GuestPagePermission.None; Permission <= GuestPagePermission.All; Permission++)
            {
                GuestPage Page = new GuestPage { HostPage = (IntPtr)0x10000, Permissions = Permission, IsAlias = true };
                Page.Watch.Written = true;
                Assert.Equal(Permission, Page.Permissions);

                GuestPage Changed = Page.WithPermissions(GuestPagePermission.All & ~Permission, true);
                Assert.Equal(GuestPagePermission.All & ~Permission, Changed.Permissions);
                Assert.Equal(Page.HostPage, Changed.HostPage);
                Assert.True(Changed.IsAlias);
                Assert.True(Changed.WriteRetained);
                Assert.True(Changed.Watch.Written);
                Assert.Equal(Permission, Page.Permissions);
            }
        }
    }
}
