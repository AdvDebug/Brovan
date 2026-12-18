using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation;
using Xunit;

namespace Brovan.Tests
{
    public sealed unsafe class PageMirrorTests
    {
        private const ulong Base = 0x10000;
        private const int Pages = 2;
        private const int PageBytes = 0x1000;

        private sealed class Backend : IPageMirrorBackend, IDisposable
        {
            public readonly byte* Guest;
            public readonly byte* Host;

            public Backend(int pages = Pages)
            {
                nuint bytes = (nuint)pages * PageBytes;
                Guest = (byte*)NativeMemory.AllocZeroed(bytes);
                Host = (byte*)NativeMemory.AlignedAlloc(bytes, PageBytes);
                NativeMemory.Clear(Host, bytes);
                _pages = pages;
                _states = new MirrorPage[pages];
                _mirrored = new bool[pages];
            }

            public bool FinishResult = true;
            public int Hides;
            public int Reveals;
            public byte HostAtHide;
            private readonly MirrorPage[] _states;
            private readonly bool[] _mirrored;
            private readonly int _pages;

            private bool Inside(ulong page) => page >= Base && page < Base + (ulong)_pages * PageBytes;

            private static int Index(ulong page) => (int)((page - Base) / PageBytes);

            public bool IsRangeMapped(ulong address, ulong size) => true;

            public ref MirrorPage FindMirror(ulong pageBase)
            {
                if (!Inside(pageBase) || !_mirrored[Index(pageBase)])
                    return ref Unsafe.NullRef<MirrorPage>();
                return ref _states[Index(pageBase)];
            }

            public ref MirrorPage BeginMirror(ulong pageBase, GuestPagePermission permission)
            {
                _mirrored[Index(pageBase)] = true;
                return ref _states[Index(pageBase)];
            }

            public void EndMirror(ulong pageBase, bool reveal)
            {
                _mirrored[Index(pageBase)] = false;
                _states[Index(pageBase)] = default;
            }

            public void Reveal(ulong pageBase) => Reveals++;

            public void Hide(ulong address, ulong size)
            {
                Hides++;
                HostAtHide = Host[0x20];
            }

            public IntPtr HostPage(ulong pageBase) => Inside(pageBase) ? (IntPtr)(Guest + (pageBase - Base)) : IntPtr.Zero;

            public bool Finish() => FinishResult;

            public void Dispose()
            {
                NativeMemory.Free(Guest);
                NativeMemory.AlignedFree(Host);
            }
        }

        [Fact]
        public void FlushWritesOnlyChangedBytesForEverySixteenByteMask()
        {
            using Backend Memory = new Backend();
            PageMirror Mirror = new PageMirror(Memory);
            Assert.True(Mirror.Mirror(Base, PageBytes, (IntPtr)Memory.Host, GuestPagePermission.ReadWrite, out ulong Token));

            for (int first = 0; first <= ushort.MaxValue; first += PageBytes / 16)
            {
                Assert.True(Mirror.CompleteGuestAccess(Base, ref Memory.FindMirror(Base), GuestPagePermission.ReadWrite, GuestPagePermission.Write));
                for (int i = 0; i < PageBytes; i++)
                {
                    if (((first + i / 16) & (1 << (i % 16))) != 0)
                        Memory.Guest[i] ^= 1;
                    Memory.Host[i] = 0xAA;
                }

                Assert.True(Mirror.Flush(Base, Token));
                for (int i = 0; i < PageBytes; i++)
                {
                    bool changed = ((first + i / 16) & (1 << (i % 16))) != 0;
                    Assert.Equal(changed ? Memory.Guest[i] : (byte)0xAA, Memory.Host[i]);
                }
            }
        }

        [Theory]
        [InlineData(1, 1)]
        [InlineData(3, 15)]
        [InlineData(5, 16)]
        [InlineData(9, 17)]
        [InlineData(13, PageBytes + 31)]
        public void FlushStaysWithinTheMappedBytes(int start, int size)
        {
            using Backend Memory = new Backend();
            PageMirror Mirror = new PageMirror(Memory);
            Assert.True(Mirror.Mirror(Base + (ulong)start, (ulong)size, (IntPtr)(Memory.Host + start),
                GuestPagePermission.ReadWrite, out ulong Token));
            for (int i = 0; i < start + size; i += PageBytes)
            {
                ulong page = Base + (ulong)i;
                Assert.True(Mirror.CompleteGuestAccess(page, ref Memory.FindMirror(page), GuestPagePermission.ReadWrite, GuestPagePermission.Write));
            }

            new Span<byte>(Memory.Guest, Pages * PageBytes).Fill(0x44);
            Assert.True(Mirror.Flush(Base + (ulong)start, Token));
            for (int i = 0; i < Pages * PageBytes; i++)
                Assert.Equal(i >= start && i < start + size ? 0x44 : 0, Memory.Host[i]);
        }

        [Fact]
        public void ConsecutiveUploadsRetainWriteUntilIdle()
        {
            using Backend Memory = new Backend();
            PageMirror Mirror = new PageMirror(Memory);
            Assert.True(Mirror.Mirror(Base, Pages * PageBytes, (IntPtr)Memory.Host, GuestPagePermission.ReadWrite, out ulong Token));
            ref MirrorPage Page = ref Memory.FindMirror(Base);
            Assert.True(Mirror.CompleteGuestAccess(Base, ref Page, GuestPagePermission.ReadWrite, GuestPagePermission.Write));
            Memory.Guest[0] = 1;
            Assert.True(Mirror.Flush(Base, Token, true));
            Assert.Null(Page.Twin);
            Assert.Equal(1, Memory.Host[0]);
            Assert.True(Mirror.Flush(Base, Token, true));

            for (byte value = 2; value <= 3; value++)
            {
                Assert.True(Mirror.CompleteGuestAccess(Base, ref Page, GuestPagePermission.ReadWrite, GuestPagePermission.Write));
                Memory.Guest[0] = value;
                Assert.True(Mirror.Flush(Base, Token, true));
                Assert.Equal(value, Memory.Host[0]);
                Assert.Equal(value == 3, Page.Twin != null);
            }

            int reveals = Memory.Reveals;
            Memory.Guest[0] = 1;
            Assert.True(Mirror.Flush(Base, Token, true));
            Assert.Equal(1, Memory.Host[0]);
            for (int idle = 1; idle <= 16; idle++)
                Assert.True(Mirror.Flush(Base, Token, true));
            Assert.NotNull(Page.Twin);
            Assert.Equal(reveals, Memory.Reveals);
            Assert.True(Mirror.Flush(Base, Token, true));
            Assert.Null(Page.Twin);
            Assert.Equal(reveals + 1, Memory.Reveals);

            Assert.True(Mirror.CompleteGuestAccess(Base, ref Page, GuestPagePermission.ReadWrite, GuestPagePermission.Write));
            Memory.Guest[0] = 1;
            Assert.True(Mirror.Flush(Base, Token, true));
            Assert.NotNull(Page.Twin);
        }

        [Fact]
        public void RewritingTheSameBytesRetainsWrite()
        {
            using Backend Memory = new Backend();
            PageMirror Mirror = new PageMirror(Memory);
            Assert.True(Mirror.Mirror(Base, Pages * PageBytes, (IntPtr)Memory.Host, GuestPagePermission.ReadWrite, out ulong Token));
            ref MirrorPage Page = ref Memory.FindMirror(Base);
            for (int round = 0; round < 2; round++)
            {
                Assert.True(Mirror.CompleteGuestAccess(Base, ref Page, GuestPagePermission.ReadWrite, GuestPagePermission.Write));
                Memory.Guest[0] = 0;
                Assert.True(Mirror.Flush(Base, Token, true));
                Assert.Equal(round == 1, Page.Twin != null);
            }
        }

        [Fact]
        public void HostWriteUpdatesOnlyTheWrittenPartOfTheTwin()
        {
            using Backend Memory = new Backend();
            PageMirror Mirror = new PageMirror(Memory);
            Assert.True(Mirror.Mirror(Base, PageBytes, (IntPtr)Memory.Host, GuestPagePermission.ReadWrite, out ulong Token));
            Assert.True(Mirror.CompleteGuestAccess(Base, ref Memory.FindMirror(Base), GuestPagePermission.ReadWrite, GuestPagePermission.Write));
            Memory.Guest[7] = 12;
            Memory.Guest[8] = 34;
            Mirror.AfterHostWrite(Base + 8, 1);
            Assert.Equal(34, Memory.Host[8]);
            Memory.Guest[8] = 0;
            Assert.True(Mirror.Flush(Base, Token));
            Assert.Equal(12, Memory.Host[7]);
            Assert.Equal(0, Memory.Host[8]);
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void RetainedUploadDrainsWithoutTouchingAReplacement(bool invalidate)
        {
            using Backend Memory = new Backend();
            PageMirror Mirror = new PageMirror(Memory);
            Assert.True(Mirror.Mirror(Base, Pages * PageBytes, (IntPtr)Memory.Host, GuestPagePermission.ReadWrite, out ulong Token));
            ref MirrorPage Page = ref Memory.FindMirror(Base);
            for (byte value = 1; value <= 2; value++)
            {
                Assert.True(Mirror.CompleteGuestAccess(Base, ref Page, GuestPagePermission.ReadWrite, GuestPagePermission.Write));
                Memory.Guest[0] = value;
                Assert.True(Mirror.Flush(Base, Token, true));
            }
            Assert.NotNull(Page.Twin);
            Memory.Guest[0] = 3;
            Assert.True(invalidate ? Mirror.Invalidate(Base, Token) : Mirror.Flush(Base, Token));
            Assert.Null(Page.Twin);
            Assert.Equal(3, Memory.Host[0]);
            if (invalidate)
            {
                Memory.Host[0] = 4;
                Assert.True(Mirror.CompleteGuestAccess(Base, ref Page, GuestPagePermission.ReadWrite, GuestPagePermission.Read));
                Assert.Equal(4, Memory.Guest[0]);
            }
            Assert.True(Mirror.Unmirror(Base, Token));
            Assert.True(Mirror.Mirror(Base, PageBytes, (IntPtr)Memory.Host, GuestPagePermission.ReadWrite, out ulong Replacement));
            Assert.False(Mirror.Invalidate(Base, Token));
            Assert.False(Mirror.Flush(Base, Token, true));
            Assert.True(Mirror.Unmirror(Base, Replacement));
        }

        [Fact]
        public void LostInvalidateCopiesHostBytesInBeforeRevealing()
        {
            using Backend Memory = new Backend();
            PageMirror Mirror = new PageMirror(Memory);
            Assert.True(Mirror.Mirror(Base, Pages * PageBytes, (IntPtr)Memory.Host, GuestPagePermission.ReadWrite, out ulong Token));
            Assert.True(Mirror.CompleteGuestAccess(Base, ref Memory.FindMirror(Base), GuestPagePermission.ReadWrite, GuestPagePermission.Read));

            Memory.Host[0x10] = 0xAB;
            Memory.Host[PageBytes + 0x10] = 0xCD;
            Memory.FinishResult = false;
            Assert.False(Mirror.Invalidate(Base, Token));
            Memory.FinishResult = true;
            Mirror.Unmirror(Base, Token);

            Assert.False(Mirror.HasRanges);
            Assert.Equal(0xAB, Memory.Guest[0x10]);
            Assert.Equal(0xCD, Memory.Guest[PageBytes + 0x10]);
        }

        [Fact]
        public void LostInvalidateKeepsGuestWritesAndHostBytesOnADirtyPage()
        {
            using Backend Memory = new Backend();
            PageMirror Mirror = new PageMirror(Memory);
            Assert.True(Mirror.Mirror(Base, Pages * PageBytes, (IntPtr)Memory.Host, GuestPagePermission.ReadWrite, out ulong Token));
            Assert.True(Mirror.CompleteGuestAccess(Base, ref Memory.FindMirror(Base), GuestPagePermission.ReadWrite, GuestPagePermission.Write));
            Memory.Guest[0x20] = 0x5A;

            Memory.Host[0x200] = 0xAB;
            Memory.FinishResult = false;
            Assert.False(Mirror.Invalidate(Base, Token));
            Memory.FinishResult = true;

            Assert.False(Mirror.HasRanges);
            Assert.Equal(0x5A, Memory.Host[0x20]);
            Assert.Equal(0x5A, Memory.Guest[0x20]);
            Assert.Equal(0xAB, Memory.Guest[0x200]);
        }

        [Fact]
        public void InvalidateLeavesARangeAloneUntilAPageIsCurrent()
        {
            using Backend Memory = new Backend();
            PageMirror Mirror = new PageMirror(Memory);
            Assert.True(Mirror.Mirror(Base, Pages * PageBytes, (IntPtr)Memory.Host, GuestPagePermission.ReadWrite, out ulong Token));
            int Hides = Memory.Hides;

            Assert.True(Mirror.Invalidate(Base, Token));
            Assert.Equal(Hides, Memory.Hides);

            Assert.True(Mirror.CompleteGuestAccess(Base, ref Memory.FindMirror(Base), GuestPagePermission.ReadWrite, GuestPagePermission.Read));
            Assert.True(Mirror.Invalidate(Base, Token));
            Assert.Equal(Hides + 1, Memory.Hides);

            Assert.True(Mirror.Invalidate(Base, Token));
            Assert.Equal(Hides + 1, Memory.Hides);

            Memory.Host[0x40] = 0x99;
            Assert.True(Mirror.CompleteGuestAccess(Base, ref Memory.FindMirror(Base), GuestPagePermission.ReadWrite, GuestPagePermission.Read));
            Assert.Equal(0x99, Memory.Guest[0x40]);
        }

        [Fact]
        public void InvalidateHidesBeforeItSendsGuestWrites()
        {
            using Backend Memory = new Backend();
            PageMirror Mirror = new PageMirror(Memory);
            Assert.True(Mirror.Mirror(Base, Pages * PageBytes, (IntPtr)Memory.Host, GuestPagePermission.ReadWrite, out ulong Token));
            Assert.True(Mirror.CompleteGuestAccess(Base, ref Memory.FindMirror(Base), GuestPagePermission.ReadWrite, GuestPagePermission.Write));
            Memory.Guest[0x20] = 0x5A;
            int Reveals = Memory.Reveals;

            Assert.True(Mirror.Invalidate(Base, Token));

            Assert.Equal(0, Memory.HostAtHide);
            Assert.Equal(0x5A, Memory.Host[0x20]);
            Assert.Equal(Reveals, Memory.Reveals);
        }

        [Fact]
        public void ProtectingMirroredPagesBringsThemUpToDate()
        {
            using Backend Memory = new Backend();
            PageMirror Mirror = new PageMirror(Memory);
            Assert.True(Mirror.Mirror(Base, Pages * PageBytes, (IntPtr)Memory.Host, GuestPagePermission.ReadWrite, out _));

            Memory.Host[PageBytes + 0x30] = 0x77;
            Assert.True(Mirror.CompleteGuestAccess(Base, ref Memory.FindMirror(Base), GuestPagePermission.ReadWrite, GuestPagePermission.Write));
            Memory.Guest[0x20] = 0x5A;

            Assert.True(Mirror.DropOverlapping(Base, Pages * PageBytes, false));

            Assert.Equal(0x5A, Memory.Host[0x20]);
            Assert.Equal(0x77, Memory.Guest[PageBytes + 0x30]);
        }

        [Fact]
        public void RemovedMirroredPagesAreNotCopied()
        {
            using Backend Memory = new Backend();
            PageMirror Mirror = new PageMirror(Memory);
            Assert.True(Mirror.Mirror(Base, Pages * PageBytes, (IntPtr)Memory.Host, GuestPagePermission.ReadWrite, out _));

            Memory.Host[0x30] = 0x77;
            Assert.True(Mirror.DropOverlapping(Base, Pages * PageBytes, true));

            Assert.Equal(0, Memory.Guest[0x30]);
        }
    }
}
