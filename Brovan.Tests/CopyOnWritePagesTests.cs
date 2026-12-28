using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation;
using Xunit;

namespace Brovan.Tests
{
    public sealed unsafe class CopyOnWritePagesTests
    {
        private const ulong Base = 0x100000;
        private const ulong PageBytes = 0x1000;
        private const int Count = 16;

        private sealed class Guest : ICopyOnWriteBackend, IPageProtectionBinding, IBackingFreeSite<BackingBlock>, IPageBackingSite<BackingBlock>, IDisposable
        {
            public readonly GuestPageMap Map = new GuestPageMap(1UL << 37);
            public readonly BackingTable<BackingBlock> Backings = new();
            public readonly BackingFrees<BackingBlock> Frees;
            public readonly PageBackings<BackingBlock> PageBackings;
            public readonly GuestPageRecords Records;
            public readonly CopyOnWritePages Copies;
            public readonly IntPtr[] Shown = new IntPtr[Count];
            public readonly bool[] Writable = new bool[Count];
            public readonly List<IntPtr> Freed = new();
            public readonly IntPtr File = Allocate();
            public readonly IntPtr Own = Allocate();
            public ViewSwap Answer = ViewSwap.Done;
            public int Swaps;

            public Guest(GuestPagePermission Permission)
            {
                Frees = new BackingFrees<BackingBlock>(Backings, this);
                PageBackings = new PageBackings<BackingBlock>(Backings, Frees, this);
                Copies = new CopyOnWritePages(Map, Backings, PageBackings, Frees, this);
                Records = new GuestPageRecords(Map, 1UL << 37, new PageProtection(this).Watch);
                Records.UseCopies(Copies);
                new Span<byte>((void*)File, (int)(Count * PageBytes)).Fill(0x11);
                Backings.Add(Own, new BackingBlock { Size = Count * PageBytes, Held = true });
                BackingBlock Shared = new BackingBlock { Size = Count * PageBytes, PrivateBase = Own, AliasPages = Count };
                Backings.Add(File, Shared);
                for (int i = 0; i < Count; i++)
                    Show(i, File, Permission);
            }

            public void Show(int Page, IntPtr Block, GuestPagePermission Permission)
            {
                Shown[Page] = Block + Page * (int)PageBytes;
                Map.Set(Address(Page), new GuestPage { HostPage = Shown[Page], OwnedBacking = Block, IsAlias = true, CopyOnWrite = true, Permissions = Permission });
            }

            private static IntPtr Allocate()
            {
                void* Memory = NativeMemory.AlignedAlloc((nuint)(Count * PageBytes), (nuint)PageBytes);
                new Span<byte>(Memory, (int)(Count * PageBytes)).Clear();
                return (IntPtr)Memory;
            }

            public static ulong Address(int Page) => Base + (ulong)Page * PageBytes;

            public GuestPage Page(int Index) => Map.TryGetValue(Address(Index), out GuestPage Held) ? Held : null!;

            public byte See(int Page) => *(byte*)Shown[Page];

            public void Unmap(int Index)
            {
                Map.Remove(Address(Index), out GuestPage Held);
                PageBackings.ReleasePage(Address(Index), Held, false);
                Frees.Flush();
            }

            public ViewSwap ShowPrivate(ulong address, ulong size, IntPtr host, GuestPagePermission permission)
            {
                Swaps++;
                if (Answer is ViewSwap.Refused or ViewSwap.Lost)
                    return Answer;
                for (ulong Offset = 0; Offset < size; Offset += PageBytes)
                {
                    int Index = (int)((address + Offset - Base) / PageBytes);
                    Assert.False(Writable[Index]);
                    // Another processor can read the page at any time, so the bytes are there before it is shown.
                    Assert.Equal(See(Index), *(byte*)(host + (nint)Offset));
                    Shown[Index] = host + (nint)Offset;
                }
                return Answer;
            }

            public bool GiveWrite(ulong address, ulong size, GuestPagePermission permission)
            {
                for (ulong Offset = 0; Offset < size; Offset += PageBytes)
                {
                    Assert.False(Page((int)((address + Offset - Base) / PageBytes)).CopyOnWrite);
                    Writable[(int)((address + Offset - Base) / PageBytes)] = true;
                }
                return true;
            }

            public bool HoldsMappingLock => true;
            public bool IsRangeMapped(ulong address, ulong size) => true;
            public bool ApplyProtection(ulong address, ulong size, MemoryProtection protection) => true;
            public void ProtectionChanged() { }
            public IntPtr HostPage(ulong pageBase) => IntPtr.Zero;
            public bool IsBackingStillMapped(IntPtr Start, ulong Size) => false;
            public void ForgetBlock(IntPtr Base, BackingBlock Block) { }
            public void FreeBlock(IntPtr Base, BackingBlock Block) => Freed.Add(Base);
            public void DiscardRun(HostDiscardRuns.Run Run, BackingBlock Block) { }
            public void DiscardableAgain(BackingBlock Block) { }
            public void PageLeft(BackingBlock Block, IntPtr HostPage) { }

            public void Dispose()
            {
                NativeMemory.AlignedFree((void*)File);
                NativeMemory.AlignedFree((void*)Own);
            }
        }

        [Fact]
        public void AHostWriteTakesItsPagesAndLeavesTheFile()
        {
            using Guest Guest = new Guest(GuestPagePermission.ReadExecute);
            Assert.False(Guest.Records.TryGetHostPointer(Guest.Address(2), 8, false, out _, out _));
            Assert.True(Guest.Records.TryWritePages(Guest.Address(3) - 4, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }));

            Assert.Equal(1, Guest.Swaps);
            Assert.Equal(5, Guest.See(3));
            Assert.Equal(0x11, *(byte*)(Guest.File + 3 * (int)PageBytes));
            Assert.Equal(0x11, *(byte*)(Guest.Shown[2] + 100));
            Assert.False(Guest.Writable[3]);
            Assert.True(Guest.Page(1).CopyOnWrite && !Guest.Page(2).CopyOnWrite && !Guest.Page(3).CopyOnWrite && Guest.Page(4).CopyOnWrite);
            Assert.Equal(GuestPagePermission.ReadExecute, Guest.Page(3).Permissions);
            Assert.True(Guest.Records.TryGetHostPointer(Guest.Address(2), 2 * (int)PageBytes, false, out _, out _));
            Assert.False(Guest.Records.TryGetHostPointer(Guest.Address(3), 2 * (int)PageBytes, false, out _, out _));
        }

        [Fact]
        public void AGuestWriteIsServedOnceAndOnlyWhereTheGuestMayWrite()
        {
            using Guest Guest = new Guest(GuestPagePermission.ReadWrite);
            Guest.Show(6, Guest.File, GuestPagePermission.Read);

            Assert.True(Guest.Copies.TryCompleteWrite(Guest.Address(5) + 12));
            Assert.True(Guest.Writable[5]);
            Assert.False(Guest.Copies.TryCompleteWrite(Guest.Address(5) + 12));
            Assert.False(Guest.Copies.TryCompleteWrite(Guest.Address(6)));
            Assert.Equal(1, Guest.Swaps);
        }

        [Fact]
        public void ARefusedSwapKeepsThePageAndFailsTheWrite()
        {
            using Guest Guest = new Guest(GuestPagePermission.ReadWrite);
            Guest.Answer = ViewSwap.Refused;
            Assert.False(Guest.Records.TryWritePages(Guest.Address(4), new byte[] { 9 }));
            Assert.True(Guest.Page(4).CopyOnWrite);
            Assert.Equal(0x11, Guest.See(4));

            Guest.Answer = ViewSwap.Done;
            Assert.True(Guest.Records.TryWritePages(Guest.Address(4), new byte[] { 9 }));
            Assert.Equal(9, Guest.See(4));
        }

        [Fact]
        public void WithoutRoomForMappingsTheWholeFileIsCopied()
        {
            using Guest Guest = new Guest(GuestPagePermission.ReadWrite);
            Guest.Answer = ViewSwap.OverBudget;
            Assert.True(Guest.Copies.TryCompleteWrite(Guest.Address(7)));

            for (int i = 0; i < Count; i++)
                Assert.True(!Guest.Page(i).CopyOnWrite && Guest.Shown[i] == Guest.Own + i * (int)PageBytes && Guest.Writable[i] && Guest.See(i) == 0x11);
            Assert.Equal(new[] { Guest.File }, Guest.Freed);
        }

        [Fact]
        public void EachBlockGoesWithItsLastPage()
        {
            using Guest Guest = new Guest(GuestPagePermission.ReadWrite);
            Assert.True(Guest.Copies.TryCompleteWrite(Guest.Address(0)));
            for (int i = 1; i < Count; i++)
                Guest.Unmap(i);
            Assert.Equal(new[] { Guest.File }, Guest.Freed);
            Guest.Unmap(0);
            Assert.Equal(new[] { Guest.File, Guest.Own }, Guest.Freed);
        }

        [Fact]
        public void AFileThatNobodyWroteGivesBothBlocksBack()
        {
            using Guest Guest = new Guest(GuestPagePermission.Read);
            for (int i = 0; i < Count; i++)
                Guest.Unmap(i);
            Assert.Equal(new[] { Guest.File, Guest.Own }, Guest.Freed);
        }

        [Fact]
        public void AFileHasOneGuestAddress()
        {
            BackingBlock Block = new BackingBlock { Size = Count * PageBytes };
            Assert.True(CopyOnWritePages.TryPlace(Block, Base, 0));
            Assert.True(CopyOnWritePages.TryPlace(Block, Base + 3 * PageBytes, 3 * PageBytes));
            Assert.False(CopyOnWritePages.TryPlace(Block, Base + 4 * PageBytes, 3 * PageBytes));
            Assert.False(CopyOnWritePages.TryPlace(new BackingBlock(), PageBytes, 2 * PageBytes));
        }
    }
}
