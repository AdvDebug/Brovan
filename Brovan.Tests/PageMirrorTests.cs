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
            public readonly byte* Guest = (byte*)NativeMemory.AllocZeroed(Pages * PageBytes);
            public readonly byte* Host = (byte*)NativeMemory.AllocZeroed(Pages * PageBytes);
            public bool FinishResult = true;
            public int Hides;
            public int Reveals;
            public byte HostAtHide;
            private readonly MirrorPage[] _states = new MirrorPage[Pages];
            private readonly bool[] _mirrored = new bool[Pages];

            private static bool Inside(ulong page) => page >= Base && page < Base + Pages * PageBytes;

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
                NativeMemory.Free(Host);
            }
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
