using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Brovan.Core.Emulation.OS.Windows;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Brovan.Tests
{
    public sealed unsafe class SectionFillTests : IDisposable
    {
        private const ulong Chunk = 0x10000;

        private readonly string HostPath = Path.Combine(Path.GetTempPath(), "brovan-section-fill-" + Guid.NewGuid().ToString("N"));
        private IntPtr Storage;
        private SafeFileHandle File;

        public void Dispose()
        {
            File?.Dispose();
            if (Storage != IntPtr.Zero)
                NativeMemory.Free((void*)Storage);
            System.IO.File.Delete(HostPath);
        }

        private static byte ByteAt(ulong Offset) => (byte)(Offset * 31 + (Offset >> 16) + 1);

        private SectionFill FillOver(ulong FileBytes, ulong StorageBytes)
        {
            byte[] Data = new byte[FileBytes];
            for (ulong i = 0; i < FileBytes; i++)
                Data[i] = ByteAt(i);
            System.IO.File.WriteAllBytes(HostPath, Data);

            Storage = (IntPtr)NativeMemory.AllocZeroed((nuint)StorageBytes);
            File = System.IO.File.OpenHandle(HostPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return new SectionFill(null, null, File, (long)FileBytes, Storage, StorageBytes);
        }

        private bool Holds(ulong Offset, ulong Length, ulong FileBytes)
        {
            byte* Bytes = (byte*)Storage;
            for (ulong i = Offset; i < Offset + Length; i++)
            {
                if (Bytes[i] != (i < FileBytes ? ByteAt(i) : 0))
                    return false;
            }

            return true;
        }

        [Fact]
        public void AClaimReadsItsChunksAndTheWholeFillClosesTheFile()
        {
            SectionFill Fill = FillOver(4 * Chunk, 4 * Chunk);
            Assert.True(Fill.TryClaim(0, 4 * Chunk, out SectionFill.Claim Waited, out SectionFill.Claim Mine));
            Assert.Null(Waited);
            Assert.Single(Mine.Runs);

            Assert.True(Fill.ReadRuns(Mine, CancellationToken.None));
            Fill.Publish(Mine, true, true);

            Assert.True(Fill.IsComplete);
            Assert.True(Fill.IsFilled(0, 4 * Chunk));
            Assert.True(Holds(0, 4 * Chunk, 4 * Chunk));
            Assert.False(Fill.HoldsFile);
            Assert.True(Mine.Read.Task.IsCompleted);
        }

        [Fact]
        public void AnOverlappingRangeWaitsForTheClaimThatReadsIt()
        {
            SectionFill Fill = FillOver(4 * Chunk, 4 * Chunk);
            Assert.True(Fill.TryClaim(Chunk, 2 * Chunk, out _, out SectionFill.Claim First));

            Assert.True(Fill.TryClaim(0, 4 * Chunk, out SectionFill.Claim Waited, out SectionFill.Claim Mine));
            Assert.Same(First, Waited);
            Assert.Null(Mine);
            Assert.False(Fill.IsFilled(Chunk, Chunk));

            Fill.Publish(First, Fill.ReadRuns(First, CancellationToken.None), true);
            Assert.True(Fill.IsFilled(Chunk, 2 * Chunk));
            Assert.False(Fill.IsComplete);
        }

        [Fact]
        public void AClaimTakesOnlyTheChunksStillMissing()
        {
            SectionFill Fill = FillOver(4 * Chunk, 4 * Chunk);
            Assert.True(Fill.TryClaim(Chunk, Chunk, out _, out SectionFill.Claim Middle));
            Fill.Publish(Middle, Fill.ReadRuns(Middle, CancellationToken.None), true);

            Assert.True(Fill.TryClaim(0, 4 * Chunk, out _, out SectionFill.Claim Rest));
            Assert.Equal(new[] { (0UL, Chunk), (2 * Chunk, 2 * Chunk) }, Rest.Runs);
        }

        [Fact]
        public void AWalkReadsAheadUpToTheFirstChunkThatIsNotMissing()
        {
            SectionFill Fill = FillOver(8 * Chunk, 8 * Chunk);
            Assert.Equal(0UL, Fill.NextReadAhead(0, Chunk));
            Assert.Equal(Chunk, Fill.NextReadAhead(Chunk, Chunk));
            Assert.Equal(Chunk, Fill.NextReadAhead(Chunk, Chunk));
            Assert.Equal(2 * Chunk, Fill.NextReadAhead(2 * Chunk, Chunk));
            Assert.Equal(0UL, Fill.NextReadAhead(6 * Chunk, Chunk));

            Assert.True(Fill.TryClaim(4 * Chunk, Chunk, out _, out SectionFill.Claim Middle));
            Assert.True(Fill.TryClaim(0, Chunk, out SectionFill.Claim Waited, out SectionFill.Claim Walk, 7 * Chunk));
            Assert.Null(Waited);
            Assert.Equal(new[] { (0UL, 4 * Chunk) }, Walk.Runs);
            Fill.Publish(Middle, true, true);

            Walk.Reached = 2 * Chunk;
            Fill.Publish(Walk, false, true);
            Assert.True(Fill.IsFilled(0, 2 * Chunk));
            Assert.True(Fill.TryClaim(Chunk, Chunk, out _, out SectionFill.Claim None, 2 * Chunk));
            Assert.Null(None);
        }

        [Fact]
        public void BytesPastTheFileStayZero()
        {
            ulong FileBytes = Chunk + 123;
            SectionFill Fill = FillOver(FileBytes, 3 * Chunk);
            Assert.True(Fill.TryClaim(0, 3 * Chunk, out _, out SectionFill.Claim Mine));
            Assert.True(Fill.ReadRuns(Mine, CancellationToken.None));
            Fill.Publish(Mine, true, true);

            Assert.True(Holds(0, 3 * Chunk, FileBytes));
        }

        [Fact]
        public void AFailedReadLeavesItsChunksMissingAndTheSecondFailureRefuses()
        {
            SectionFill Fill = FillOver(2 * Chunk, 2 * Chunk);
            Fill.CloseFile();

            Assert.True(Fill.TryClaim(0, Chunk, out _, out SectionFill.Claim First));
            Assert.False(Fill.ReadRuns(First, CancellationToken.None));
            Fill.Publish(First, false, true);
            Assert.False(Fill.IsFilled(0, Chunk));

            Assert.True(Fill.TryClaim(0, Chunk, out _, out SectionFill.Claim Second));
            Fill.Publish(Second, Fill.ReadRuns(Second, CancellationToken.None), true);

            Assert.False(Fill.TryClaim(0, Chunk, out _, out _));
        }

        [Fact]
        public void AFailedChunkDoesNotRefuseAnotherRange()
        {
            SectionFill Fill = FillOver(2 * Chunk, 2 * Chunk);
            Assert.True(Fill.TryClaim(0, Chunk, out _, out SectionFill.Claim First));
            Fill.Publish(First, false, true);
            Assert.True(Fill.TryClaim(0, Chunk, out _, out SectionFill.Claim Second));
            Fill.Publish(Second, false, true);
            Assert.False(Fill.TryClaim(0, Chunk, out _, out _));

            Assert.True(Fill.TryClaim(Chunk, Chunk, out _, out SectionFill.Claim Other));
            Assert.True(Fill.ReadRuns(Other, CancellationToken.None));
            Fill.Publish(Other, true, true);
            Assert.True(Holds(Chunk, Chunk, 2 * Chunk));
        }

        [Fact]
        public void ReadsStopAtTheLengthTheFileHadAtCreation()
        {
            ulong Captured = Chunk + 100;
            FillOver(2 * Chunk, 2 * Chunk);
            SectionFill Fill = new SectionFill(null, null, File, (long)Captured, Storage, 2 * Chunk);
            Assert.True(Fill.TryClaim(0, 2 * Chunk, out _, out SectionFill.Claim Mine));
            Assert.True(Fill.ReadRuns(Mine, CancellationToken.None));
            Fill.Publish(Mine, true, true);

            Assert.True(Holds(0, 2 * Chunk, Captured));
        }

        [Fact]
        public void AReadThatFailsPartwayKeepsWhatItReadAndBlamesOnlyTheChunkItReached()
        {
            SectionFill Fill = FillOver(4 * Chunk, 4 * Chunk);
            Assert.True(Fill.TryClaim(0, 4 * Chunk, out _, out SectionFill.Claim Mine));
            Assert.True(Fill.ReadRuns(Mine, CancellationToken.None));
            Mine.Reached = Chunk + 0x100;
            Fill.Publish(Mine, false, true);

            Assert.True(Fill.IsFilled(0, Chunk));
            Assert.False(Fill.IsFilled(Chunk, Chunk));
            for (int Attempt = 0; Attempt < 2; Attempt++)
            {
                Assert.True(Fill.TryClaim(2 * Chunk, 2 * Chunk, out _, out SectionFill.Claim Later));
                Later.Reached = Later.Runs[0].Start;
                Fill.Publish(Later, false, true);
            }

            Assert.False(Fill.TryClaim(2 * Chunk, Chunk, out _, out _));
            Assert.True(Fill.TryClaim(Chunk, Chunk, out _, out SectionFill.Claim Retry));
            Assert.Equal(new[] { (Chunk, Chunk) }, Retry.Runs);
        }

        [Fact]
        public void ACancelledReadCountsNoFailure()
        {
            SectionFill Fill = FillOver(2 * Chunk, 2 * Chunk);
            using CancellationTokenSource Cancelled = new CancellationTokenSource();
            Cancelled.Cancel();

            for (int Attempt = 0; Attempt < 3; Attempt++)
            {
                Assert.True(Fill.TryClaim(0, Chunk, out _, out SectionFill.Claim Mine));
                Assert.False(Fill.ReadRuns(Mine, Cancelled.Token));
                Fill.Publish(Mine, false, false);
            }

            Assert.True(Fill.TryClaim(0, Chunk, out _, out SectionFill.Claim Last));
            Assert.True(Fill.ReadRuns(Last, CancellationToken.None));
        }

        [Fact]
        public void AReleaseDuringAReadClosesTheFileWhenTheReadEnds()
        {
            SectionFill Fill = FillOver(2 * Chunk, 2 * Chunk);
            Assert.True(Fill.TryClaim(0, Chunk, out _, out SectionFill.Claim Mine));

            Fill.CloseFile();
            Assert.True(Fill.HoldsFile);

            Fill.Publish(Mine, Fill.ReadRuns(Mine, CancellationToken.None), true);
            Assert.False(Fill.HoldsFile);
            Assert.True(Holds(0, Chunk, 2 * Chunk));
        }
    }
}
