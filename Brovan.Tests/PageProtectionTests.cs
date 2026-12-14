using System;
using System.Collections;
using System.Reflection;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation;
using Xunit;

namespace Brovan.Tests
{
    public sealed class PageProtectionTests
    {
        private const ulong Base = 0x10000;
        private const ulong PageBytes = 0x1000;
        private const int Pages = 4096;

        private sealed class Binding : IPageProtectionBinding
        {
            private readonly IntPtr Host;

            public Binding(IntPtr Host = default) => this.Host = Host;

            public bool HoldsMappingLock => true;

            public bool IsRangeMapped(ulong address, ulong size) => true;

            public bool ApplyProtection(ulong address, ulong size, MemoryProtection protection) => true;

            public void ProtectionChanged()
            {
            }

            public IntPtr HostPage(ulong pageBase) => Host == IntPtr.Zero ? IntPtr.Zero : Host + (nint)(pageBase - Base);
        }

        private static int RecordCapacity(PageProtection Protection)
        {
            object Records = typeof(PageProtection).GetField("_pages", BindingFlags.Instance | BindingFlags.NonPublic).GetValue(Protection);
            return (int)Records.GetType().GetProperty("Capacity").GetValue(Records);
        }

        private static bool Written(PageProtection Protection, ulong Page)
        {
            Span<ulong> Bits = stackalloc ulong[1];
            Assert.Equal(WriteWatchStatus.Ok, Protection.Watch.Query(Page, 1, Bits));
            return Bits[0] == 1;
        }

        [Fact]
        public void ForgettingMostWatchedPagesGivesTheirRecordsBack()
        {
            PageProtection Protection = new PageProtection(new Binding(), 0);
            Assert.Equal(WriteWatchStatus.Ok, Protection.Watch.Watch(Base, Pages * PageBytes, GuestPagePermission.ReadWrite));
            int Full = RecordCapacity(Protection);
            Assert.True(Full >= Pages);

            ulong Kept = Base + 7 * PageBytes;
            Assert.True(Protection.TryCompleteAccess(Kept, BackendMemoryAccessType.WriteProtected));
            Protection.Forget(Base, 7 * PageBytes);
            Protection.Forget(Kept + PageBytes, (Pages - 8) * PageBytes);

            Assert.True(RecordCapacity(Protection) < Full / 64);
            Assert.True(Protection.HasPages);
            Assert.True(Written(Protection, Kept));
            Assert.False(Written(Protection, Base));

            Assert.Equal(WriteWatchStatus.Ok, Protection.Watch.Watch(Base, 7 * PageBytes, GuestPagePermission.ReadWrite));
            Assert.True(Written(Protection, Kept));
        }

        [Fact]
        public void ForgettingEveryWatchedPageLeavesNoRecords()
        {
            PageProtection Protection = new PageProtection(new Binding(), 0);
            Assert.Equal(WriteWatchStatus.Ok, Protection.Watch.Watch(Base, Pages * PageBytes, GuestPagePermission.ReadWrite));
            Protection.Forget(Base, Pages * PageBytes);

            Assert.False(Protection.HasPages);
            Assert.False(Protection.Overlaps(Base, Pages * PageBytes));
            Assert.True(RecordCapacity(Protection) < 8);
        }

        [Fact]
        public void ATableAllowedItsSpareRecordsKeepsThem()
        {
            PageProtection Protection = new PageProtection(new Binding(), int.MaxValue);
            Assert.Equal(WriteWatchStatus.Ok, Protection.Watch.Watch(Base, Pages * PageBytes, GuestPagePermission.ReadWrite));
            int Full = RecordCapacity(Protection);
            Protection.Forget(Base, Pages * PageBytes);

            Assert.Equal(Full, RecordCapacity(Protection));
        }

        [Fact]
        public void UnmirroringEveryPageGivesTheRecordsBack()
        {
            if (Environment.GetEnvironmentVariable("BROVAN_NO_PAGE_MIRROR") == "1")
                return;

            IntPtr Memory = Marshal.AllocHGlobal((nint)(Pages * PageBytes));
            try
            {
                PageProtection Protection = new PageProtection(new Binding(Memory), 0);
                Assert.True(Protection.Mirrors.Mirror(Base, Pages * PageBytes, Memory, GuestPagePermission.ReadWrite, out ulong Token));
                Assert.True(RecordCapacity(Protection) >= Pages);

                Assert.True(Protection.Mirrors.Unmirror(Base, Token));
                Assert.True(RecordCapacity(Protection) < 8);
            }
            finally
            {
                Marshal.FreeHGlobal(Memory);
            }
        }

        [Fact]
        public void ForgettingAFewWatchedPagesKeepsTheTable()
        {
            PageProtection Protection = new PageProtection(new Binding(), 0);
            Assert.Equal(WriteWatchStatus.Ok, Protection.Watch.Watch(Base, Pages * PageBytes, GuestPagePermission.ReadWrite));
            int Full = RecordCapacity(Protection);
            Protection.Forget(Base, Pages / 4 * PageBytes);

            Assert.Equal(Full, RecordCapacity(Protection));
        }
    }
}
