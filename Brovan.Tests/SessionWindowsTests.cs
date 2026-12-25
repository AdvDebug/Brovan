using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed unsafe class SessionWindowsTests : IDisposable
    {
        private const uint Topmost = 0x8;
        private const uint Visible = 0x10000000;

        private readonly IntPtr File;
        private readonly Dictionary<int, IntPtr> Blocks = new();
        private readonly List<IntPtr> Memory = new();
        private readonly HashSet<ulong> Ended = new();

        public SessionWindowsTests() => File = Allocate(UserHandleTable.FileBytes);

        private IntPtr Allocate(nuint Bytes)
        {
            IntPtr Address = (IntPtr)NativeMemory.AllocZeroed(Bytes);
            Memory.Add(Address);
            return Address;
        }

        public void Dispose() => Memory.ForEach(Each => NativeMemory.Free((void*)Each));

        // One guest process with its own row of top-level windows, the top first.
        private sealed class Member
        {
            internal readonly UserHandleTable Table;
            internal readonly SessionWindows Windows;
            internal readonly List<WinWindow> Row = new();
            internal readonly uint ProcessId;
            private readonly int Block;
            private int Used;

            internal Member(SessionWindowsTests Test, int Slot, ulong Desktop = 1, ulong Epoch = 1)
            {
                ProcessId = (uint)(1000 + Slot);
                Table = new UserHandleTable(Test.Allocate(0x1000), Test.File, 0, new MemberIncarnation(Slot, (ulong)(Slot + 1) << 32 | Epoch, Epoch), ProcessId, Holder => !Test.Ended.Contains(Holder), Test.Ended.Contains);
                Windows = new SessionWindows(Table, Desktop, Desktop == 1, Window => Window.OwnFrame ?? default, (Index, Create) =>
                {
                    if (!Test.Blocks.TryGetValue(Index, out IntPtr Records) && Create)
                        Test.Blocks[Index] = Records = Test.Allocate((nuint)SessionWindows.BlockBytes);
                    return (Records, null);
                });
                Block = Table.ClaimBlock();
            }

            internal WinWindow Create(string Title, bool Linked = true)
            {
                int Index = Block * UserHandles.BlockIndexes + Used++;
                WinWindow Window = new WinWindow { Hwnd = 0x70000u | (uint)Index, ClassName = "Class", Title = Title, OwnerThreadId = ProcessId + 5000, Visible = true };
                Table.Write((ushort)Index, 0x1000, 7, 0xD1, WinSysHelper.UserHandleTypeWindow, 7, false);
                Publish(Window);
                if (Linked)
                {
                    Row.Insert(0, Window);
                    Place(0, 1, WindowPlacing.Top);
                }

                return Window;
            }

            internal void Publish(WinWindow Window) => Windows.Publish((ushort)Window.Hwnd, Window);

            internal void Place(int First, int Count, WindowPlacing Placing, long? Ceiling = null)
            {
                Windows.PlaceAt(Row, First, Count, Placing, Ceiling);
                Row.ForEach(Publish);
            }

            internal void Move(WinWindow Window, int To, WindowPlacing Placing)
            {
                Row.Remove(Window);
                Row.Insert(To, Window);
                Place(To, 1, Placing);
            }
        }

        // The whole row as a third process reads it, by title.
        private static string Order(Member Reader)
        {
            List<SessionWindowPlace> Places = new();
            Reader.Windows.AddRow(0, Places);
            return string.Concat(Places.Select(Each => Reader.Windows.Find(Each.Hwnd).Title));
        }

        [Fact]
        public void AWindowIsReadByOthersAsItsOwnerPublishedIt()
        {
            Member First = new Member(this, 0);
            Member Second = new Member(this, 1);
            WinWindow Window = First.Create("one");
            (Window.X, Window.Y, Window.Width, Window.Height) = (3, 4, 50, 60);
            Window.OwnFrame = new WindowInsets(1, 2, 3, 4);
            Window.UserData = 77;
            Window.Style = 0x84000000;
            First.Publish(Window);

            WinWindow Seen = Second.Windows.Find(Window.Hwnd);
            Assert.Equal("one", Seen.Title);
            Assert.Equal("Class", Seen.ClassName);
            Assert.Equal((3, 4, 50U, 60U), (Seen.X, Seen.Y, Seen.Width, Seen.Height));
            Assert.Equal(new WindowInsets(1, 2, 3, 4), Seen.OwnFrame);
            Assert.Equal(77UL, Seen.UserData);
            Assert.Equal(0x84000000 | Visible, Seen.Style);
            Assert.Equal(1000U, Seen.Foreign.ProcessId);

            // The process itself has the window, not a copy of it.
            Assert.Null(First.Windows.Find(Window.Hwnd));
            Assert.Null(Second.Windows.Find(Window.Hwnd ^ 0x10000));
            Assert.NotNull(Second.Windows.Find(Window.Hwnd | 0x7FFF0000));
        }

        [Fact]
        public void LongTextsAreCutAndNewTextsReplaceOldOnes()
        {
            Member First = new Member(this, 0);
            Member Second = new Member(this, 1);
            WinWindow Window = First.Create(new string('x', 600));
            Assert.Equal(new string('x', SessionWindows.TextCharacters), Second.Windows.Find(Window.Hwnd).Title);

            Window.ClassName = new string('c', SessionWindows.ClassCharacters);
            Window.Title = "short";
            First.Publish(Window);
            Assert.Equal("short", Second.Windows.Find(Window.Hwnd).Title);
            Assert.Equal(SessionWindows.ClassCharacters, Second.Windows.Find(Window.Hwnd).ClassName.Length);
        }

        [Fact]
        public void TheLastOneThatWasRaisedIsOnTopInTheWholeSession()
        {
            Member First = new Member(this, 0);
            Member Second = new Member(this, 1);
            Member Reader = new Member(this, 2);
            WinWindow A = First.Create("a");
            WinWindow B = Second.Create("b");
            First.Create("c");
            Assert.Equal("cba", Order(Reader));

            // A process with one window changes nothing in its own row, and still comes to the top.
            Second.Move(B, 0, WindowPlacing.Top);
            Assert.Equal("bca", Order(Reader));
            Second.Move(B, 0, WindowPlacing.Bottom);
            Assert.Equal("cab", Order(Reader));
            First.Move(A, 0, WindowPlacing.Top);
            Assert.Equal("acb", Order(Reader));
        }

        [Fact]
        public void AWindowBehindAnotherOneStandsDirectlyBehindIt()
        {
            Member First = new Member(this, 0);
            Member Second = new Member(this, 1);
            Member Reader = new Member(this, 2);
            WinWindow A = First.Create("a");
            Second.Create("b");
            WinWindow C = First.Create("c");
            First.Create("d");
            Assert.Equal("dcba", Order(Reader));

            First.Move(A, 1, WindowPlacing.Below);
            Assert.Equal("dacb", Order(Reader));

            // Above one of its own, but not above the windows of others over that one.
            Second.Create("e");
            WinWindow F = First.Create("f");
            Assert.Equal("fedacb", Order(Reader));
            First.Move(F, First.Row.IndexOf(C) - 1, WindowPlacing.Above);
            Assert.Equal("edafcb", Order(Reader));
        }

        [Fact]
        public void AWindowGoesBehindTheOneOfAnotherProcess()
        {
            Member First = new Member(this, 0);
            Member Second = new Member(this, 1);
            Member Reader = new Member(this, 2);
            First.Create("a");
            WinWindow B = First.Create("b");
            Second.Create("c");
            WinWindow D = First.Create("d");
            WinWindow E = Second.Create("e");
            E.OwnerThreadId = 42;
            Second.Publish(E);
            WinWindow Behind = Second.Create("f");
            Behind.OwnerThreadId = 42;
            Second.Publish(Behind);
            Second.Move(Behind, 2, WindowPlacing.Bottom);
            Second.Move(Behind, 2, WindowPlacing.Above);
            Assert.Equal("edcfba", Order(Reader));

            long Rank = First.Windows.RankBehindForeground(E.Hwnd).Value;
            Assert.Equal(Behind.Rank, Rank);
            First.Row.Remove(D);
            First.Row.Insert(0, D);
            First.Place(0, 1, WindowPlacing.Below, Rank);
            Assert.True(D.Rank < Behind.Rank);
            Assert.True(D.Rank > B.Rank);
        }

        [Fact]
        public void TheSamePlaceTakesAnyNumberOfInserts()
        {
            Member First = new Member(this, 0);
            Member Second = new Member(this, 1);
            Member Reader = new Member(this, 2);
            Second.Create("z");
            WinWindow A = First.Create("a");
            WinWindow B = First.Create("b");
            First.Create("c");
            Second.Create("y");
            for (int i = 0; i < 500; i++)
            {
                First.Move(i % 2 == 0 ? A : B, 1, WindowPlacing.Below);
                Assert.Equal(i % 2 == 0 ? "ycabz" : "ycbaz", Order(Reader));
            }
        }

        [Fact]
        public void WindowsThatChangePlacesAgainAndAgainDoNotCrossThoseOfOthers()
        {
            Member First = new Member(this, 0);
            Member Second = new Member(this, 1);
            Member Reader = new Member(this, 2);
            Second.Create("z");
            WinWindow A = First.Create("a");
            WinWindow B = First.Create("b");
            Second.Create("y");
            WinWindow Top = First.Create("t");
            Second.Create("x");
            for (int i = 0; i < 500; i++)
            {
                WinWindow Lower = i % 2 == 0 ? B : A;
                First.Move(Lower, First.Row.Count - 1, WindowPlacing.Below);
                Assert.Equal(i % 2 == 0 ? "xtyabz" : "xtybaz", Order(Reader));
            }

            for (int i = 0; i < 500; i++)
            {
                WinWindow Upper = i % 2 == 0 ? B : A;
                First.Move(Upper, 1, WindowPlacing.Above);
                Assert.Equal(i % 2 == 0 ? "xtybaz" : "xtyabz", Order(Reader));
            }

            Assert.True(Top.Rank > A.Rank);
        }

        [Fact]
        public void TopmostWindowsStandAboveAllOthers()
        {
            Member First = new Member(this, 0);
            Member Second = new Member(this, 1);
            Member Reader = new Member(this, 2);
            WinWindow A = First.Create("a");
            A.ExStyle = Topmost;
            First.Publish(A);
            Second.Create("b");
            Assert.Equal("ab", Order(Reader));
            A.ExStyle = 0;
            First.Publish(A);
            Assert.Equal("ba", Order(Reader));
        }

        [Fact]
        public void AWindowThatIsNotLinkedIsInNoRow()
        {
            Member First = new Member(this, 0);
            Member Reader = new Member(this, 1);
            WinWindow A = First.Create("a", Linked: false);
            Assert.Equal("", Order(Reader));
            Assert.NotNull(Reader.Windows.Find(A.Hwnd));

            First.Row.Add(A);
            First.Place(0, 1, WindowPlacing.Top);
            Assert.Equal("a", Order(Reader));

            First.Windows.Remove((ushort)A.Hwnd);
            First.Table.Clear((ushort)A.Hwnd);
            Assert.Equal("", Order(Reader));
            Assert.Null(Reader.Windows.Find(A.Hwnd));
        }

        private static string AdoptionsOf(Member Reader)
        {
            List<(ulong Child, ulong Parent, int Slot)> Adoptions = new();
            Reader.Windows.AddAdoptions(Adoptions);
            return string.Join(' ', Adoptions.Select(Each => $"{Each.Child:X} in {Each.Parent:X} of {Each.Slot}"));
        }

        [Fact]
        public void OnlyTheOwnerOfAParentHearsOfItsChildren()
        {
            Member First = new Member(this, 0);
            Member Second = new Member(this, 1);
            Member Reader = new Member(this, 2);
            WinWindow Parent = First.Create("parent");
            WinWindow Child = Second.Create("child");
            WinWindow MessageOnly = Second.Create("message", Linked: false);
            (MessageOnly.ParentHwnd, MessageOnly.Linked) = (unchecked((ulong)-3L), true);
            Second.Publish(MessageOnly);
            Assert.Equal("", AdoptionsOf(First));

            Child.ParentHwnd = Parent.Hwnd;
            Second.Publish(Child);
            Assert.Equal($"{Child.Hwnd:X} in {Parent.Hwnd:X} of 1", AdoptionsOf(First));
            Assert.Equal("", AdoptionsOf(Second));
            Assert.Equal("", AdoptionsOf(Reader));

            // The parent went before its process heard of the child.
            First.Windows.Remove((ushort)Parent.Hwnd);
            First.Table.Clear((ushort)Parent.Hwnd);
            Assert.True(Second.Windows.IsGone(Parent.Hwnd));
            Assert.Equal($"{Child.Hwnd:X} in {Parent.Hwnd:X} of 1", AdoptionsOf(First));

            Ended.Add(2UL << 32 | 1);
            Assert.Equal("", AdoptionsOf(First));
        }

        [Fact]
        public void OnlyAWindowThatIsCertainlyGoneIsGone()
        {
            Member First = new Member(this, 0);
            Member Second = new Member(this, 1);
            WinWindow Window = First.Create("a");
            Assert.False(Second.Windows.IsGone(Window.Hwnd));
            Assert.True(Second.Windows.IsGone(Window.Hwnd ^ 0x10000));
            Assert.Equal(0, Second.Windows.SlotOf(Window.Hwnd));

            Ended.Add(1UL << 32 | 1);
            Assert.True(Second.Windows.IsGone(Window.Hwnd));
        }

        [Fact]
        public void TheSameWindowAgainIsNoPublication()
        {
            Member First = new Member(this, 0);
            WinWindow Window = First.Create("a");
            Assert.False(First.Windows.Publish((ushort)Window.Hwnd, Window));
            Window.X++;
            Assert.True(First.Windows.Publish((ushort)Window.Hwnd, Window));
        }

        [Fact]
        public void TheWindowsOfAKilledProcessAreGoneAtOnce()
        {
            Member First = new Member(this, 0);
            Member Second = new Member(this, 1);
            Member Reader = new Member(this, 2);
            WinWindow A = First.Create("a");
            Second.Create("b");
            First.Windows.SetForeground(0, A.Hwnd, 100);
            Assert.Equal("ba", Order(Reader));
            Assert.Equal(A.Hwnd, Reader.Windows.Foreground);

            // Nobody has cleared its blocks yet.
            Ended.Add(1UL << 32 | 1);
            Assert.Equal("b", Order(Reader));
            Assert.Null(Reader.Windows.Find(A.Hwnd));
            Assert.Equal(0UL, Reader.Windows.Foreground);

            // The next owner of the block finds the old records, and nobody else takes them for its own.
            Reader.Table.ClearEnded();
            Member Next = new Member(this, 0, Epoch: 2);
            WinWindow N = Next.Create("n");
            Assert.Equal(A.Hwnd, N.Hwnd);
            Assert.Equal("nb", Order(Reader));
            Assert.Equal("n", Reader.Windows.Find(N.Hwnd).Title);
        }

        [Fact]
        public void AnotherDesktopIsNotSeen()
        {
            Member First = new Member(this, 0, Desktop: 5);
            Member Reader = new Member(this, 1);
            WinWindow A = First.Create("a");
            Assert.Equal("", Order(Reader));
            Assert.Null(Reader.Windows.Find(A.Hwnd));

            // A window of a service does not take the foreground from the user's programs.
            WinWindow B = Reader.Create("b");
            Reader.Windows.SetForeground(0, B.Hwnd, 100);
            First.Windows.SetForeground(0, A.Hwnd, 200);
            Assert.Equal(B.Hwnd, new Member(this, 2).Windows.Foreground);
        }

        [Fact]
        public void OnlyTheHolderGivesTheForegroundBack()
        {
            Member First = new Member(this, 0);
            Member Second = new Member(this, 1);
            WinWindow A = First.Create("a");
            WinWindow B = Second.Create("b");
            First.Windows.SetForeground(0, A.Hwnd, 100);
            Second.Windows.SetForeground(0, B.Hwnd, 200);
            First.Windows.SetForeground(A.Hwnd, 0, 300);
            Assert.Equal(B.Hwnd, First.Windows.Foreground);
            Assert.Equal(0UL, Second.Windows.Foreground);

            // The first process works off an older focus change of the host.
            First.Windows.SetForeground(0, A.Hwnd, 150);
            Assert.Equal(B.Hwnd, First.Windows.Foreground);
            First.Windows.SetForeground(0, A.Hwnd, 250);
            Assert.Equal(A.Hwnd, Second.Windows.Foreground);
            Second.Windows.SetForeground(0, B.Hwnd, 260);
            Ended.Add(2UL << 32 | 1);
            First.Windows.SetForeground(0, A.Hwnd, 240);
            Assert.Equal(0UL, First.Windows.Foreground);
            Assert.Equal(A.Hwnd, new Member(this, 2).Windows.Foreground);
        }

        [Fact]
        public void TheRightToTheForegroundComesFromTheParents()
        {
            Member First = new Member(this, 0);
            Member Second = new Member(this, 1);
            Member Third = new Member(this, 2);
            uint ParentOf(uint ProcessId) => ProcessId == 555 ? First.ProcessId : ProcessId == 556 ? Second.ProcessId : 0;

            Assert.True(Third.Windows.InheritsForegroundRight(Second.ProcessId, ParentOf));
            WinWindow A = First.Create("a");
            First.Windows.SetForeground(0, A.Hwnd, 100);
            Assert.True(Third.Windows.InheritsForegroundRight(First.ProcessId, ParentOf));
            Assert.True(Third.Windows.InheritsForegroundRight(555, ParentOf));
            Assert.False(Third.Windows.InheritsForegroundRight(556, ParentOf));

            Second.Windows.SetForegroundRight(Environment.TickCount64 + 60000);
            Assert.True(Third.Windows.InheritsForegroundRight(556, ParentOf));
            Second.Table.Close();
            Assert.True(Third.Windows.InheritsForegroundRight(Second.ProcessId, ParentOf));
            Second.Windows.SetForegroundRight(0);
            Assert.False(Third.Windows.InheritsForegroundRight(Second.ProcessId, ParentOf));
        }

        [Fact]
        public void AWindowWithoutARecordFileStillWorksForItsProcess()
        {
            string Folder = Directory.CreateTempSubdirectory("SessionWindows").FullName;
            try
            {
                Member Owner = new Member(this, 0);
                Member Reader = new Member(this, 1);
                WinWindow Window = Owner.Create("a");
                int Index = (ushort)Window.Hwnd;
                int Block = Index / UserHandles.BlockIndexes;
                string Location = Path.Combine(Folder, $"windows-{Block}.bin");
                int Asked = 0;
                SessionWindows Lost = new SessionWindows(Owner.Table, 1, true, Each => default, (At, Create) =>
                {
                    Asked++;
                    return SessionWindows.OpenRecords(Folder, At, Create);
                });

                // No file can be made where a folder has its name.
                Directory.CreateDirectory(Location);
                Lost.Publish(Index, Window);
                Lost.Publish(Index, Window);
                Lost.Remove(Index);
                Assert.Equal(1, Asked);
                Directory.Delete(Location);

                // What a full disk leaves. A reader does not enlarge it.
                System.IO.File.WriteAllBytes(Location, Array.Empty<byte>());
                using SessionWindows Other = new SessionWindows(Reader.Table, 1, true, Each => default, (At, Create) => SessionWindows.OpenRecords(Folder, At, Create));
                Assert.Null(Other.Find(Window.Hwnd));
                Assert.Equal(0, new FileInfo(Location).Length);

                using SessionWindows Found = new SessionWindows(Owner.Table, 1, true, Each => default, (At, Create) => SessionWindows.OpenRecords(Folder, At, Create));
                Found.Publish(Index, Window);
                Assert.Equal("a", Other.Find(Window.Hwnd).Title);
            }
            finally
            {
                Directory.Delete(Folder, true);
            }
        }

        [Fact]
        public void AReaderNeverSeesHalfAPublication()
        {
            Member First = new Member(this, 0);
            Member Reader = new Member(this, 1);
            WinWindow Window = First.Create("0000000000");
            bool Stop = false;
            Thread Writer = new Thread(() =>
            {
                for (int i = 1; !Volatile.Read(ref Stop); i++)
                {
                    Window.Title = new string((char)('0' + i % 10), 10 + i % 300);
                    (Window.X, Window.Y) = (i, i);
                    First.Publish(Window);
                }
            });
            Writer.Start();
            for (int i = 0; i < 200000; i++)
            {
                WinWindow Seen = Reader.Windows.Find(Window.Hwnd);
                Assert.Equal(Seen.X, Seen.Y);
                Assert.True(Seen.Title.AsSpan().IndexOfAnyExcept(Seen.Title[0]) < 0);
            }

            Volatile.Write(ref Stop, true);
            Writer.Join();
        }
    }
}
