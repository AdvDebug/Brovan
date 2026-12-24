using System.Text;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Emulation.OS.Windows
{
    // The parts of a file section's storage that hold its file, for a section that reads them as views map them. A chunk
    // is missing, claimed by one reader, or filled, and changes under Sync. No view covers a chunk until it is filled.
    internal sealed class SectionFill
    {
        private const int ChunkShift = 16;
        private const ulong ChunkBytes = 1UL << ChunkShift;
        private const byte Missing = 0;
        private const byte Claimed = 1;
        private const byte Filled = 2;
        private const int FailuresBeforeRefusal = 2;
        private const ulong MaxReadAheadBytes = NtReadFile.IoChunkBytes;

        internal static readonly bool Disabled = Environment.GetEnvironmentVariable("BROVAN_NO_LAZY_SECTIONS") == "1";

        private readonly object Sync = new();
        private readonly byte[] States;
        private readonly byte[] FailureCounts;
        private readonly List<Claim> Active = new();
        private readonly IntPtr Storage;
        private readonly ulong StorageSize;
        private readonly long FileLength;
        private readonly WinSysHelper Owner;
        private readonly WakeSignal Wake;
        private SafeFileHandle File;
        private int FilledChunks;
        private int Claims;
        private ulong LastEnd = ulong.MaxValue;
        private ulong ReadAheadBytes;
        private bool Released;

        internal sealed class Claim
        {
            internal readonly List<(ulong Start, ulong Length)> Runs = new();
            internal readonly TaskCompletionSource Read = new(TaskCreationOptions.RunContinuationsAsynchronously);
            internal IEmulationBackend Backend;
            internal IntPtr Pin;

            // Storage offset of the read in progress. A failed read keeps it, so only the chunk it reached counts the failure.
            internal ulong Reached;

            internal bool Covers(ulong Offset)
            {
                foreach ((ulong Start, ulong Length) in Runs)
                {
                    if (Offset >= Start && Offset - Start < Length)
                        return true;
                }

                return false;
            }
        }

        // Owner and Wake are null only in tests, which keep no count of open files and park no thread.
        internal SectionFill(WinSysHelper Owner, WakeSignal Wake, SafeFileHandle File, long FileLength, IntPtr Storage, ulong StorageSize)
        {
            this.Owner = Owner;
            this.Wake = Wake;
            this.File = File;
            this.FileLength = FileLength;
            this.Storage = Storage;
            this.StorageSize = StorageSize;
            States = new byte[(StorageSize + ChunkBytes - 1) >> ChunkShift];
            FailureCounts = new byte[States.Length];
        }

        internal bool HoldsFile => Volatile.Read(ref File) != null;

        internal bool IsComplete
        {
            get
            {
                lock (Sync)
                    return FilledChunks == States.Length;
            }
        }

        // Under KernelLock, so no other creation takes the last place before TryCreate.
        internal static bool HasRoom(BinaryEmulator Instance) =>
            !Disabled && Volatile.Read(ref Instance.WinHelper.LazySectionFiles) < MemoryBudget.LazySectionFiles;

        // Under KernelLock, at creation. False when the section copies its file instead.
        internal static bool TryCreate(BinaryEmulator Instance, WindowsFileStream Source, IntPtr Storage, ulong StorageSize, out SectionFill Fill)
        {
            Fill = null;
            WinSysHelper Owner = Instance.WinHelper;
            if (Disabled || StorageSize <= MemoryBudget.FileSectionCopyBytes)
                return false;

            if (Interlocked.Increment(ref Owner.LazySectionFiles) > MemoryBudget.LazySectionFiles)
            {
                Interlocked.Decrement(ref Owner.LazySectionFiles);
                Stats.Count(Stats.Event.CopiedOverBudget);
                return false;
            }

            SafeFileHandle File = null;
            try
            {
                File = System.IO.File.OpenHandle(Source.EffectiveReadHostPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

                // The file at the path may have been renamed and replaced since the guest opened it, so it must be the one the
                // guest's stream holds open.
                if (!Source.TryGetHandleIdentity(out ulong Volume, out ulong IdLow, out ulong IdHigh)
                    || !GeneralHelper.IO.TryGetHandleIdentity(File, out ulong PinnedVolume, out ulong PinnedLow, out ulong PinnedHigh)
                    || PinnedVolume != Volume || PinnedLow != IdLow || PinnedHigh != IdHigh)
                {
                    File.Dispose();
                    Interlocked.Decrement(ref Owner.LazySectionFiles);
                    Stats.Count(Stats.Event.CopiedUnmatchedFile);
                    return false;
                }

                Fill = new SectionFill(Owner, Instance.WakeSignal, File, RandomAccess.GetLength(File), Storage, StorageSize);
                Stats.Count(Stats.Event.Lazy);
                Stats.Count(Stats.Event.LazyBytes, (long)StorageSize);
                return true;
            }
            catch (Exception Error)
            {
                File?.Dispose();
                Interlocked.Decrement(ref Owner.LazySectionFiles);
                Utils.LogError($"[SectionFill] \"{Source.GuestPath}\" copies at creation, its file could not be kept open: {Error.Message}");
                return false;
            }
        }

        // Under the address space lock.
        internal bool IsFilled(ulong Offset, ulong Size)
        {
            ClippedRange(Offset, Size, out ulong First, out ulong End);
            lock (Sync)
            {
                for (ulong Chunk = First; Chunk < End; Chunk++)
                {
                    if (States[Chunk] != Filled)
                        return false;
                }
            }

            return true;
        }

        /// <summary>
        /// Fills the chunks of [Offset, Offset + Size) before a view maps them. True when they hold the file. False with
        /// STATUS_PENDING when the thread parked until a read ends and the syscall runs again, or with the failure.
        /// </summary>
        internal static bool EnsureFilled(BinaryEmulator Instance, WinSection Section, ulong Offset, ulong Size, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            while (true)
            {
                SectionFill Fill;
                Claim Waited = null;
                Claim Mine = null;
                using (Instance.AddressSpace.Hold())
                {
                    Fill = Section.Fill;
                    if (Fill == null)
                        return true;

                    if (Section.Released)
                    {
                        Status = NTSTATUS.STATUS_INVALID_HANDLE;
                        return false;
                    }

                    if (!Fill.TryClaim(Offset, Size, out Waited, out Mine, Fill.NextReadAhead(Offset, Size)))
                    {
                        Status = NTSTATUS.STATUS_IN_PAGE_ERROR;
                        return false;
                    }

                    if (Waited == null && Mine == null)
                        return true;

                    if (Mine != null)
                    {
                        Mine.Backend = Instance._emulator;
                        Mine.Pin = Mine.Backend?.PinBacking(Fill.Storage, Fill.StorageSize) ?? IntPtr.Zero;
                        if (Mine.Pin == IntPtr.Zero)
                        {
                            Stats.Count(Stats.Event.PinRefused);
                            Fill.Publish(Mine, Fill.ReadRuns(Mine, CancellationToken.None), true);
                            continue;
                        }
                    }
                }

                if (Mine != null)
                {
                    FillJob Job = new FillJob(Instance, Fill, Mine);
                    if (!Instance.WinHelper.HostJobs.TryStart(Job, RetainedBytes(Mine)))
                    {
                        Stats.Count(Stats.Event.JobRefused);
                        Fill.Publish(Mine, Fill.ReadRuns(Mine, CancellationToken.None), true);
                        Fill.Unpin(Mine);
                        continue;
                    }

                    Waited = Mine;
                }
                else
                {
                    Stats.Count(Stats.Event.WaitedForOther);
                }

                if (!Waited.Read.Task.IsCompleted && Instance.WinHelper.TryRetrySyscallWhenDone(Waited.Read.Task))
                {
                    Stats.Count(Stats.Event.Parked);
                    Status = NTSTATUS.STATUS_PENDING;
                    return false;
                }

                WaitForRead(Instance, Waited.Read.Task, true);
            }
        }

        /// <summary>
        /// Fills the whole section in the calling thread, for a caller that cannot park. Under KernelLock. False when part of
        /// the file could not be read.
        /// </summary>
        internal static bool Complete(BinaryEmulator Instance, WinSection Section, Stats.Event Reason)
        {
            bool Counted = false;
            while (true)
            {
                SectionFill Fill;
                Claim Waited = null;
                Claim Mine = null;
                using (Instance.AddressSpace.Hold())
                {
                    Fill = Section.Fill;
                    if (Fill == null || Section.Released)
                        return true;

                    if (!Fill.TryClaim(0, Fill.StorageSize, out Waited, out Mine))
                        return false;

                    if (Waited == null && Mine == null)
                        return true;

                    if (Mine != null)
                    {
                        Mine.Backend = Instance._emulator;
                        Mine.Pin = Mine.Backend?.PinBacking(Fill.Storage, Fill.StorageSize) ?? IntPtr.Zero;
                    }
                }

                if (!Counted)
                {
                    Stats.Count(Reason);
                    Counted = true;
                }

                if (Waited != null)
                {
                    WaitForRead(Instance, Waited.Read.Task, false);
                    continue;
                }

                bool Read = Fill.ReadRuns(Mine, CancellationToken.None);
                Fill.Publish(Mine, Read, true);
                Fill.Unpin(Mine);
                if (!Read)
                    return false;
            }
        }

        // The section is gone, or its file is about to name another one. A read in flight closes the file when it ends.
        internal void CloseFile()
        {
            lock (Sync)
            {
                Released = true;
                if (Claims != 0)
                    return;
            }

            DropFile();
        }

        private static long RetainedBytes(Claim Mine) => 256 + (long)Mine.Runs.Capacity * 16;

        // A caller that walks guest state under KernelLock waits holding it, a bounded host block.
        private static void WaitForRead(BinaryEmulator Instance, Task Read, bool MayLeaveKernelLock)
        {
            if (Read.IsCompleted)
                return;

            Stats.Count(Stats.Event.HostBlock);
            if (!MayLeaveKernelLock)
            {
                Read.Wait();
                return;
            }

            using WinSysHelper.KernelLockRelease Release = Instance.WinHelper.LeaveKernelLock();
            Read.Wait();
        }

        private static void ChunkRange(ulong Offset, ulong Size, out ulong First, out ulong End)
        {
            First = Offset >> ChunkShift;
            End = (Offset + Size + ChunkBytes - 1) >> ChunkShift;
        }

        private void ClippedRange(ulong Offset, ulong Size, out ulong First, out ulong End)
        {
            ulong Start = Math.Min(Offset, StorageSize);
            ChunkRange(Start, Math.Min(Size, StorageSize - Start), out First, out End);
        }

        // A range that starts where the last one ended reads ahead, twice as far each time, so a walk in small views starts few
        // reads. A parked call asks for its range again, which moves nothing.
        internal ulong NextReadAhead(ulong Offset, ulong Size)
        {
            lock (Sync)
            {
                if (Offset + Size == LastEnd)
                    return ReadAheadBytes;

                ReadAheadBytes = Offset == LastEnd ? Math.Min(Math.Max(ReadAheadBytes * 2, Size), MaxReadAheadBytes) : 0;
                LastEnd = Offset + Size;
                return ReadAheadBytes;
            }
        }

        // Under the address space lock. False when a missing chunk of the range already failed to read twice in a row. The read
        // ahead stops at the first chunk that is not simply missing.
        internal bool TryClaim(ulong Offset, ulong Size, out Claim Waited, out Claim Mine, ulong ReadAhead = 0)
        {
            Waited = null;
            Mine = null;
            ClippedRange(Offset, Size, out ulong First, out ulong End);
            lock (Sync)
            {
                bool AnyMissing = false;
                bool Refused = false;
                for (ulong Chunk = First; Chunk < End; Chunk++)
                {
                    if (States[Chunk] == Claimed)
                    {
                        Waited = OwnerOf(Chunk << ChunkShift);
                        return true;
                    }

                    if (States[Chunk] == Missing)
                    {
                        AnyMissing = true;
                        Refused |= FailureCounts[Chunk] >= FailuresBeforeRefusal;
                    }
                }

                if (!AnyMissing)
                    return true;

                if (Refused)
                    return false;

                ClippedRange(Offset, Size + ReadAhead, out _, out ulong AheadEnd);
                while (End < AheadEnd && States[End] == Missing && FailureCounts[End] == 0)
                    End++;

                Mine = new Claim();
                for (ulong Chunk = First; Chunk < End; Chunk++)
                {
                    if (States[Chunk] != Missing)
                        continue;

                    States[Chunk] = Claimed;
                    ulong Start = Chunk << ChunkShift;
                    ulong Length = Math.Min(ChunkBytes, StorageSize - Start);
                    int Last = Mine.Runs.Count - 1;
                    if (Last >= 0 && Mine.Runs[Last].Start + Mine.Runs[Last].Length == Start)
                        Mine.Runs[Last] = (Mine.Runs[Last].Start, Mine.Runs[Last].Length + Length);
                    else
                        Mine.Runs.Add((Start, Length));
                }

                Mine.Reached = Mine.Runs[0].Start;
                Active.Add(Mine);
                Claims++;
                return true;
            }
        }

        // Under Sync.
        private Claim OwnerOf(ulong Offset)
        {
            foreach (Claim Candidate in Active)
            {
                if (Candidate.Covers(Offset))
                    return Candidate;
            }

            throw new InvalidOperationException("A claimed chunk has no claim.");
        }

        // Off every guest lock. Bytes past the file's end stay as the fresh storage holds them, zero.
        internal unsafe bool ReadRuns(Claim Mine, CancellationToken Token)
        {
            SafeFileHandle Handle = Volatile.Read(ref File);
            Mine.Reached = Mine.Runs[0].Start;
            if (Handle == null)
                return false;

            try
            {
                foreach ((ulong Start, ulong Length) in Mine.Runs)
                {
                    ulong Done = 0;
                    Mine.Reached = Start;
                    while (Done < Length && (long)(Start + Done) < FileLength)
                    {
                        Mine.Reached = Start + Done;
                        if (Token.IsCancellationRequested)
                            return false;

                        ulong Left = Math.Min(Length - Done, (ulong)FileLength - (Start + Done));
                        int Want = (int)Math.Min(Left, (ulong)NtReadFile.IoChunkBytes);
                        int Read;
                        try
                        {
                            Read = RandomAccess.Read(Handle, new Span<byte>((byte*)Storage + Start + Done, Want), (long)(Start + Done));
                        }
                        catch (IOException) when ((Start + Done) >> ChunkShift != (Start + Done + (ulong)Want - 1) >> ChunkShift)
                        {
                            Read = ReadByChunk(Handle, Mine, Start + Done, (ulong)Want, Token);
                            if (Read < Want)
                                return false;
                        }

                        if (Read <= 0)
                            break;

                        Done += (ulong)Read;
                    }

                    Stats.Count(Stats.Event.BytesFilled, (long)Done);
                }

                return true;
            }
            catch (Exception Error)
            {
                Utils.LogError($"[SectionFill] A read of a file section failed: {Error.Message}");
                return false;
            }
        }

        // After a read across chunks failed, reads it again up to each chunk boundary, so Reached names the chunk that fails.
        private unsafe int ReadByChunk(SafeFileHandle Handle, Claim Mine, ulong Offset, ulong Length, CancellationToken Token)
        {
            ulong Done = 0;
            while (Done < Length)
            {
                if (Token.IsCancellationRequested)
                    return (int)Done;

                ulong At = Offset + Done;
                Mine.Reached = At;
                ulong ChunkEnd = ((At >> ChunkShift) + 1) << ChunkShift;
                int Want = (int)Math.Min(Length - Done, ChunkEnd - At);
                int Read;
                try
                {
                    Read = RandomAccess.Read(Handle, new Span<byte>((byte*)Storage + Offset + Done, Want), (long)(Offset + Done));
                }
                catch (IOException Error)
                {
                    Utils.LogError($"[SectionFill] A read of a file section failed at 0x{Offset + Done:X}: {Error.Message}");
                    return (int)Done;
                }

                if (Read <= 0)
                    return (int)Length;

                Done += (ulong)Read;
            }

            return (int)Done;
        }

        internal void Publish(Claim Mine, bool Read, bool CountFailure)
        {
            bool Drop;
            lock (Sync)
            {
                foreach ((ulong Start, ulong Length) in Mine.Runs)
                {
                    ChunkRange(Start, Length, out ulong First, out ulong End);
                    for (ulong Chunk = First; Chunk < End; Chunk++)
                    {
                        ulong ChunkStart = Chunk << ChunkShift;
                        ulong ChunkEnd = Math.Min(ChunkStart + ChunkBytes, StorageSize);
                        if (Read || ChunkEnd <= Mine.Reached)
                        {
                            States[Chunk] = Filled;
                            FilledChunks++;
                            FailureCounts[Chunk] = 0;
                            continue;
                        }

                        States[Chunk] = Missing;
                        if (CountFailure && ChunkStart <= Mine.Reached && FailureCounts[Chunk] < byte.MaxValue)
                            FailureCounts[Chunk]++;
                    }
                }

                Active.Remove(Mine);
                Claims--;
                Drop = Claims == 0 && (Released || FilledChunks == States.Length);
            }

            if (!Read && CountFailure)
                Stats.Count(Stats.Event.Failed);
            if (Drop)
                DropFile();
            Mine.Read.TrySetResult();
            Wake?.Bump();
        }

        // Through the backend that took the pin, which a late job reaches after BinaryEmulator.Dispose dropped its own reference.
        private void Unpin(Claim Mine)
        {
            IntPtr Pin = Interlocked.Exchange(ref Mine.Pin, IntPtr.Zero);
            if (Pin != IntPtr.Zero)
                Mine.Backend?.UnpinBacking(Pin);
        }

        private void DropFile()
        {
            SafeFileHandle Handle = Interlocked.Exchange(ref File, null);
            if (Handle == null)
                return;

            Handle.Dispose();
            if (Owner != null)
                Interlocked.Decrement(ref Owner.LazySectionFiles);
        }

        // Reads off KernelLock. The pass, or the rundown at guest end, gives the pin back.
        private sealed class FillJob : HostJob
        {
            private readonly BinaryEmulator Instance;
            private readonly SectionFill Fill;
            private readonly Claim Mine;

            internal FillJob(BinaryEmulator Instance, SectionFill Fill, Claim Mine)
            {
                this.Instance = Instance;
                this.Fill = Fill;
                this.Mine = Mine;
            }

            internal override Task RunAsync(CancellationToken Token)
            {
                bool Read = Fill.ReadRuns(Mine, Token);
                Fill.Publish(Mine, Read, !Token.IsCancellationRequested);
                return Task.CompletedTask;
            }

            internal override void Complete(BinaryEmulator Instance) => Fill.Unpin(Mine);

            internal override void Discard() => Fill.Unpin(Mine);
        }

        internal static class Stats
        {
            internal enum Event
            {
                Lazy,
                LazyBytes,
                CopiedOverBudget,
                CopiedUnmatchedFile,
                BytesFilled,
                Parked,
                WaitedForOther,
                HostBlock,
                CompletedForShare,
                CompletedForRename,
                Failed,
                JobRefused,
                PinRefused,
            }

            private static readonly PeriodicStats Log = new PeriodicStats("BROVAN_SECTION_FILL_STATS", "Section fill:", Describe);
            private static readonly int Events = Enum.GetValues<Event>().Length;
            private static readonly StatsSlots Slots = new StatsSlots(Events + 1);

            internal static void Report()
            {
                if (Log.Enabled)
                    Log.Report();
            }

            internal static void Count(Event What, long Amount = 1)
            {
                if (!Log.Enabled)
                    return;

                long[] S = Slots.Current.Values;
                S[(int)What] += Amount;
                Log.TickSlot(ref S[Events]);
            }

            private static void Describe(StringBuilder sb)
            {
                for (int i = 0; i < Events; i++)
                    sb.Append(' ').Append((Event)i).Append('=').Append(Slots.Sum(i));
            }
        }
    }
}
