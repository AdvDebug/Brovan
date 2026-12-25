using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed unsafe class UserHandleTableTests : IDisposable
    {
        private const int EntryWords = 4;
        private const int DesktopField = 2;
        private const int StateField = 3;

        private readonly IntPtr File = (IntPtr)NativeMemory.AllocZeroed(UserHandleTable.FileBytes);
        private readonly List<IntPtr> Pages = new List<IntPtr>();
        private readonly HashSet<ulong> Ended = new HashSet<ulong>();
        private readonly HashSet<ulong> Unreadable = new HashSet<ulong>();

        private UserHandleTable Open(int Slot, ulong Epoch)
        {
            IntPtr Own = (IntPtr)NativeMemory.AllocZeroed(0x1000);
            Pages.Add(Own);
            return new UserHandleTable(Own, File, 0, new MemberIncarnation(Slot, HolderOf(Slot, Epoch), Epoch), (uint)(1000 + Slot), Holder => !Ended.Contains(Holder) && !Unreadable.Contains(Holder),
                Ended.Contains);
        }

        private static ulong HolderOf(int Slot, ulong Epoch) => (ulong)(Slot + 1) << 32 | Epoch;

        private ulong Entry(int Index, int Field) => ((ulong*)File)[Index * EntryWords + Field];

        private static ushort FirstOf(int Block) => (ushort)(Block * UserHandles.BlockIndexes);

        public void Dispose()
        {
            NativeMemory.Free((void*)File);
            foreach (IntPtr Page in Pages)
                NativeMemory.Free((void*)Page);
        }

        [Fact]
        public void EveryBlockHasOneMemberAndEveryoneSeesItsEntries()
        {
            UserHandleTable First = Open(0, 1);
            UserHandleTable Second = Open(1, 2);
            int Block = First.ClaimBlock();
            int Other = Second.ClaimBlock();
            Assert.Equal(UserHandles.FirstClaimedBlock, Block);
            Assert.NotEqual(Block, Other);

            First.Write(FirstOf(Block), 0x1000, 7, 0xD1, Type: 1, Uniq: 0x123, Destroyed: false);
            Assert.Equal(0xD1UL, Entry(FirstOf(Block), DesktopField));
            Assert.Equal(0x0123_0001UL, Entry(FirstOf(Block), StateField));
            First.MarkDestroyed(FirstOf(Block));
            Assert.Equal(0x0123_0101UL, Entry(FirstOf(Block), StateField));

            Assert.True(Second.TryFindOwner(Block, out _, out MemberIncarnation Owner, out uint ProcessId));
            Assert.Equal(new MemberIncarnation(0, HolderOf(0, 1), 1), Owner);
            Assert.Equal(1000U, ProcessId);
        }

        [Fact]
        public void AnEntryOfTheFirstPageStaysWithItsProcess()
        {
            UserHandleTable First = Open(0, 1);
            First.Write(UserHandles.DesktopIndex, 0x1000, 7, 0xD1, Type: 1, Uniq: 1, Destroyed: false);
            Assert.Equal(0UL, Entry(UserHandles.DesktopIndex, StateField));
        }

        [Fact]
        public void TheBlockOfAKilledMemberIsEmptyBeforeItIsTakenAgain()
        {
            UserHandleTable Killed = Open(0, 1);
            UserHandleTable Neighbour = Open(1, 2);
            int Block = Killed.ClaimBlock();
            Killed.Write(FirstOf(Block), 0x1000, 7, 0xD1, Type: 1, Uniq: 5, Destroyed: false);

            // Its host still runs, whatever the session says about the member, and one that cannot be read may run.
            Neighbour.ClearEnded();
            Unreadable.Add(HolderOf(0, 1));
            Assert.True(Neighbour.TryFindOwner(Block, out _, out _, out _));
            Neighbour.ClearEnded();
            Assert.NotEqual(0UL, Entry(FirstOf(Block), StateField));
            Assert.NotEqual(Block, Neighbour.ClaimBlock());

            Ended.Add(HolderOf(0, 1));
            Assert.False(Neighbour.TryFindOwner(Block, out _, out _, out _));
            Neighbour.ClearEnded();
            Assert.Equal(0UL, Entry(FirstOf(Block), StateField));
            Assert.False(Neighbour.TryFindOwner(Block, out _, out _, out _));
            Assert.Equal(Block, Neighbour.ClaimBlock());
        }

        [Fact]
        public void TheNextMemberOfASlotClearsWhatTheLastOneLeft()
        {
            UserHandleTable Killed = Open(0, 1);
            int Block = Killed.ClaimBlock();
            Killed.Write(FirstOf(Block), 0x1000, 7, 0xD1, Type: 1, Uniq: 5, Destroyed: false);

            UserHandleTable Next = Open(0, 9);
            Assert.Equal(0UL, Entry(FirstOf(Block), StateField));
            Assert.Equal(Block, Next.ClaimBlock());
        }

        [Fact]
        public void AMemberThatDiedWhileItClearedIsFinishedByTheNext()
        {
            UserHandleTable Killed = Open(0, 1);
            int Block = Killed.ClaimBlock();
            Killed.Write(FirstOf(Block), 0x1000, 7, 0xD1, Type: 1, Uniq: 5, Destroyed: false);

            // The second member took the block over and got no further.
            Open(1, 2);
            ((ulong*)File)[Block] = 1UL << 56 | 1UL << 55 | 2;
            Ended.Add(HolderOf(0, 1));
            UserHandleTable Third = Open(2, 3);
            Assert.False(Third.TryFindOwner(Block, out _, out _, out _));
            Assert.NotEqual(0UL, Entry(FirstOf(Block), StateField));

            Ended.Add(HolderOf(1, 2));
            Third.ClearEnded();
            Assert.Equal(0UL, Entry(FirstOf(Block), StateField));
            Assert.Equal(Block, Third.ClaimBlock());
        }

        [Fact]
        public void AClosedMemberLeavesNothingAndWritesNothing()
        {
            UserHandleTable First = Open(0, 1);
            int Block = First.ClaimBlock();
            First.Write(FirstOf(Block), 0x1000, 7, 0xD1, Type: 1, Uniq: 5, Destroyed: false);
            First.Close();
            Assert.Equal(0UL, Entry(FirstOf(Block), StateField));

            UserHandleTable Second = Open(1, 2);
            Assert.Equal(Block, Second.ClaimBlock());
            First.Write(FirstOf(Block), 0x2000, 7, 0xD1, Type: 1, Uniq: 6, Destroyed: false);
            First.Clear(FirstOf(Block));
            Assert.Equal(0UL, Entry(FirstOf(Block), StateField));
            Assert.Equal(0, First.ClaimBlock());
            Assert.True(Second.TryFindOwner(Block, out _, out MemberIncarnation Owner, out _));
            Assert.Equal(1, Owner.Slot);
        }
    }
}
