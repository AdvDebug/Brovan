using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using static Brovan.Core.Emulation.Native;

namespace Brovan.Core.Emulation
{
    /// <summary>
    /// Owns what Unicorn's TCG code buffer holds: the cache persisted between runs so a guest
    /// does not have to be re-translated from scratch on every launch, and the end of a code
    /// generation, which drops the code of a translation burst once the guest has gone quiet.
    /// </summary>
    public static class UnicornCodeCache
    {
        // Must match BROV_RESERVE_HEADER_SIZE and BROV_BLOB_MAGIC in
        // Brovan/native/unicorn/brovan_uc.h.
        private const ulong ReserveHeaderSize = 128 * 1024;
        private const uint BlobMagic = 0x4356524B;
        private const int TrimGraceSeconds = 60;

        private static readonly object Gate = new object();

        private static readonly string[] ReasonNames =
        {
            // Order must match brov_reason in Brovan/native/unicorn/brovan_uc.h.
            "ok", "no-reservation", "unsupported-target", "truncated", "bad-magic",
            "abi-mismatch", "layout-mismatch", "host-mismatch", "target-mismatch",
            "reservation-mismatch", "prologue-mismatch", "arena-mismatch",
            "code-hash-mismatch", "slot-table-full", "audit-failed",
            "too-many-stale-blocks", "empty", "mostly-dead-code", "slot-unresolved",
            "budget-mode-mismatch", "direct-mode-mismatch", "switch-mismatch", "parallel-mode-mismatch",
        };

        // Off the managed heap: as large as the last run's translated code, and alive across image mapping.
        private static IntPtr PendingBlob;
        private static long PendingBlobLength;
        private static string BlobPath;
        private static string MarkerPath;
        private static bool Configured;
        private static bool Loaded;
        private static bool PendingResolves;
        private static int IdleResolves;
        private const int MaxIdleResolves = 8;
        private static ulong SavedUsedBytes = ulong.MaxValue;

        // Worker 0 alone reads and writes the generation state, from the scheduler hook.
        private const ulong GenerationMaxBytes = 64UL * 1024 * 1024;
        private const ulong GenerationQuietBytes = 256 * 1024;
        private const long GenerationQuietMs = 10_000;
        private const long GenerationSampleMs = 1_000;
        private static bool GenerationsOff = Environment.GetEnvironmentVariable("BROVAN_NO_CODE_GENERATIONS") == "1";
        private static readonly PeriodicStats GenerationLog = new PeriodicStats("BROVAN_CODE_GENERATION_STATS", "Code generations:", DescribeGenerations);
        private static long GenerationSampledAt;
        private static ulong GenerationFlushCount = ulong.MaxValue;
        private static ulong GenerationBase;
        private static bool GenerationRequested;
        private static bool GenerationSettling;
        private static long QuietSince;
        private static ulong QuietUsed;
        private static long GenerationsEnded;
        private static ulong GenerationBytesDropped;
        private static ulong GenerationLiveBytes;

        public static bool Enabled { get; set; } = true;

        public static bool PrintStats { get; set; }

        public static string CacheDirectory { get; set; }

        /// <summary>
        /// Formats the bytes around an audit hit, with the eight matched bytes marked.
        /// </summary>
        private static string DescribeContext(BrovAuditResult Audit)
        {
            byte[] Context = Audit.FirstContext;
            if (Context == null || Audit.FirstContextBytes == 0)
                return "(none)";

            int Count = (int)Math.Min(Audit.FirstContextBytes, (uint)Context.Length);
            int Hit = (int)Audit.FirstContextBefore;
            StringBuilder Text = new StringBuilder(Count * 3 + 8);

            for (int i = 0; i < Count; i++)
            {
                Text.Append(i == Hit ? '|' : ' ');
                Text.Append(Context[i].ToString("x2", CultureInfo.InvariantCulture));
                if (i == Hit + 7)
                    Text.Append('|');
            }

            return Text.ToString();
        }

        public static string ReasonName(uint Reason)
        {
            return Reason < ReasonNames.Length ? ReasonNames[Reason] : "reason-" + Reason.ToString(CultureInfo.InvariantCulture);
        }

        /// <summary>
        /// Reserve the address range the code cache needs. Must run before the first
        /// <see cref="Unicorn"/> instance is created, because the reservation is what
        /// pins the uc struct and the code buffer at reproducible addresses.
        /// </summary>
        public static void Configure(string GuestImagePath, string HostImagePath)
        {
            lock (Gate)
            {
                if (Configured)
                    return;

                Configured = true;

                if (!Enabled)
                {
                    // The reservation also holds the block lookup table that translated code reads.
                    if (!Unicorn.ConfigureCodeCache(0, ReserveHeaderSize + MemoryBudget.CodeBufferBytes, false))
                        Utils.LogError("[jit-cache] address reservation failed; block lookups take the slow path.");
                    return;
                }

                try
                {
                    string Directory = ResolveCacheDirectory();
                    string Key = ComputeKey(GuestImagePath, HostImagePath);

                    BlobPath = Path.Combine(Directory, Key + ".bjc");
                    MarkerPath = BlobPath + ".inflight";

                    DiscardIfPreviousRunDied();

                    ulong ReserveBase = 0;
                    // The engine takes the smaller of this and the TCG default, so it caps resident translated code.
                    ulong ReserveSize = ReserveHeaderSize + MemoryBudget.CodeBufferBytes;

                    if (File.Exists(BlobPath) && TryReadBlob(BlobPath))
                    {
                        if (Unicorn.GetBlobReservation(PendingBlob, PendingBlobLength, out ulong BlobBase, out ulong BlobSize))
                        {
                            ReserveBase = BlobBase;
                            ReserveSize = BlobSize;
                        }
                        else
                        {
                            ReleaseBlob();
                        }
                    }

                    if (!Unicorn.ConfigureCodeCache(ReserveBase, ReserveSize, true))
                    {
                        Utils.LogError("[jit-cache] address reservation failed; running without a code cache.");
                        ReleaseBlob();
                        return;
                    }

                    if (PendingBlob != IntPtr.Zero && Unicorn.GetCodeCacheReservation(out ulong GotBase, out _) && GotBase != ReserveBase)
                    {
                        // The recorded range was taken by something else. This run still
                        // records a fresh base for next time, it just cannot load today.
                        Utils.LogError($"[jit-cache] wanted reservation 0x{ReserveBase:X} but got 0x{GotBase:X}; running cold.");
                        ReleaseBlob();
                    }
                }
                catch (Exception Error)
                {
                    Utils.LogError("[jit-cache] configure failed: " + Error.Message);
                    ReleaseBlob();
                }
            }
        }

        private static unsafe bool TryReadBlob(string Path)
        {
            using FileStream Stream = File.OpenRead(Path);
            long Length = Stream.Length;

            if (Length <= 0 || Length > int.MaxValue)
                return false;

            PendingBlob = (IntPtr)NativeMemory.Alloc((nuint)Length);
            PendingBlobLength = Length;

            try
            {
                Stream.ReadExactly(new Span<byte>((void*)PendingBlob, (int)Length));
                return true;
            }
            catch (Exception)
            {
                ReleaseBlob();
                return false;
            }
        }

        private static unsafe void ReleaseBlob()
        {
            if (PendingBlob != IntPtr.Zero)
                NativeMemory.Free((void*)PendingBlob);

            PendingBlob = IntPtr.Zero;
            PendingBlobLength = 0;
        }

        /// <summary>
        /// Restore the saved cache. Call once the guest image is mapped: every restored
        /// block is verified against the guest bytes it was translated from.
        /// </summary>
        public static void TryLoad(Unicorn Engine)
        {
            lock (Gate)
            {
                if (!Enabled || Loaded || PendingBlob == IntPtr.Zero || Engine == null)
                    return;

                Loaded = true;

                try
                {
                    if (!Engine.LoadCodeCache(PendingBlob, PendingBlobLength))
                    {
                        Utils.PrintHighlight($"[!] JIT cache not reused ({ReasonName(Engine.GetCodeCacheReason())}).", true);
                        return;
                    }
                }
                finally
                {
                    ReleaseBlob();
                }

                WriteMarker();
                PendingResolves = true;

                if (Engine.GetCodeCacheInfo(out BrovCacheInfo Info))
                {
                    Utils.PrintHighlight($"[+] JIT cache restored: {Info.LoadedTbs} blocks, {Info.StaleTbs} stale, {Info.CodeGenUsed / 1024} KB.", true);
                }
            }
        }

        /// <summary>
        /// Code buffer upkeep, on worker 0 between its runs.
        /// </summary>
        public static void Maintain(Unicorn Engine)
        {
            if (Engine == null)
                return;

            ResolvePending(Engine);
            EndGenerationAfterBurst(Engine);
        }

        /// <summary>
        /// Register restored blocks whose pages had not been mapped yet at load time.
        /// Cheap: their code is already in the buffer, this only verifies and files them.
        /// </summary>
        private static void ResolvePending(Unicorn Engine)
        {
            if (!PendingResolves)
                return;

            PendingResolves = Engine.ResolveCodeCache(out uint Resolved, out _);

            // Some blocks never become verifiable. a page the guest maps once and
            // drops, say. Retrying them for the rest of the run costs a native call
            // and a guest read per pass and recovers nothing.
            IdleResolves = Resolved == 0 ? IdleResolves + 1 : 0;
            if (IdleResolves >= MaxIdleResolves)
                PendingResolves = false;
        }

        /// <summary>
        /// Ends a code generation with one block flush once a burst of translation has gone quiet.
        /// The code that still runs is then translated again close together, instead of spread over
        /// the code of the burst.
        /// </summary>
        private static void EndGenerationAfterBurst(Unicorn Engine)
        {
            long Now = Environment.TickCount64;
            long Since = Now - GenerationSampledAt;
            if (GenerationsOff || Since < GenerationSampleMs)
                return;

            GenerationSampledAt = Now;
            if (!Engine.GetCodeCacheInfo(out BrovCacheInfo Info))
            {
                GenerationsOff = true;
                Utils.LogError("[jit-cache] the engine gave no code buffer state; code generations stay off for this run.");
                return;
            }

            ulong Used = Info.CodeGenUsed;
            bool Flushed = Info.FlushCount != GenerationFlushCount;
            // Worker 0 did not sample for a while, so how quiet the guest was is not known.
            if (Flushed || Since > 2 * GenerationSampleMs || Used >= QuietUsed + GenerationQuietBytes)
            {
                if (Flushed)
                {
                    // Only a flush at a quiet point is followed by the live set alone, up to the next quiet point.
                    // A flush the engine decided can come in the middle of a burst.
                    GenerationSettling = GenerationRequested;
                    if (!GenerationRequested)
                        GenerationBase = GenerationLiveBytes;
                    GenerationRequested = false;
                    GenerationFlushCount = Info.FlushCount;
                }

                QuietSince = Now;
                QuietUsed = Used;
                return;
            }

            if (Now - QuietSince < GenerationQuietMs)
                return;

            if (GenerationSettling)
            {
                GenerationSettling = false;
                GenerationBase = Used;
                GenerationLiveBytes = Used;
                if (GenerationLog.Enabled)
                    GenerationLog.Report();
                return;
            }

            // At least as much new code as the live set, so one end never translates more than it drops.
            ulong Burst = Math.Max(Math.Min(GenerationMaxBytes, Info.CodeGenBufferSize / 8), GenerationLiveBytes);
            if (GenerationRequested || Used < GenerationBase + Burst)
                return;

            if (!Engine.RequestBlockFlush())
            {
                GenerationsOff = true;
                Utils.LogError("[jit-cache] the engine refused a block flush; code generations stay off for this run.");
                return;
            }

            GenerationRequested = true;
            GenerationsEnded++;
            GenerationBytesDropped += Used;
            if (GenerationLog.Enabled)
                GenerationLog.Report();
        }

        private static void DescribeGenerations(StringBuilder Text)
        {
            Text.Append(CultureInfo.InvariantCulture, $" {GenerationsEnded} ended, {GenerationBytesDropped / 1024} KB dropped, last live set {GenerationLiveBytes / 1024} KB.");
        }

        /// <summary>
        /// Persist the cache. Only reached on a clean shutdown, which is deliberate: the
        /// marker left behind by a crashed run is what invalidates a suspect blob.
        /// </summary>
        public static void TrySave(Unicorn Engine)
        {
            lock (Gate)
            {
                if (!Enabled || Engine == null || BlobPath == null)
                    return;

                try
                {
                    if (Engine.GetCodeCacheInfo(out BrovCacheInfo Before))
                    {
                        if (PrintStats)
                            Utils.PrintHighlight(Describe(Before), true, false, true);

                        // Start() and Dispose() can both land here; the audit scans the code
                        // of every block, so do not repeat it for nothing.
                        if (Before.CodeGenUsed == SavedUsedBytes)
                            return;

                        SavedUsedBytes = Before.CodeGenUsed;
                    }

                    string Temporary = BlobPath + "." + Environment.ProcessId.ToString(CultureInfo.InvariantCulture) + ".tmp";
                    bool Written;

                    using (FileStream Stream = File.Create(Temporary))
                        Written = Engine.SaveCodeCacheTo(Stream);

                    if (!Written)
                    {
                        File.Delete(Temporary);
                        Utils.LogError($"[jit-cache] not saved ({ReasonName(Engine.GetCodeCacheReason())}).");

                        if (!Engine.ValidateCodeCache(out BrovAuditResult Audit) && Audit.HitCount != 0)
                        {
                            Utils.LogError($"[jit-cache] audit hit {Audit.HitCount} site(s); first at +0x{Audit.FirstOffset:X} = 0x{Audit.FirstValue:X} ({Audit.FirstObject}), align {Audit.FirstOffset & 7}.");
                            Utils.LogError("[jit-cache] audit context " + DescribeContext(Audit));
                        }

                        return;
                    }

                    File.Move(Temporary, BlobPath, true);
                    TrimCacheDirectory(Path.GetDirectoryName(BlobPath));
                }
                catch (Exception Error)
                {
                    Utils.LogError("[jit-cache] save failed: " + Error.Message);
                }
                finally
                {
                    ClearMarker();
                }
            }
        }

        internal static string Describe(BrovCacheInfo Info)
        {
            return $"[#] JIT cache: {Info.TbCount} blocks, {Info.CodeGenUsed / 1024} KB of {Info.CodeGenBufferSize / (1024 * 1024)} MB, " +
                   $"{Info.SlotsUsed}/{Info.SlotCount} helper slots, {Info.FlushCount} flush(es), last: {ReasonName(Info.LastReason)}.";
        }

        private static string ResolveCacheDirectory()
        {
            string Directory = CacheDirectory;

            if (string.IsNullOrWhiteSpace(Directory))
                Directory = Path.Combine(AppContext.BaseDirectory, ".jitcache");

            System.IO.Directory.CreateDirectory(Directory);
            DiscardForeignBlobs(Directory);
            return Directory;
        }

        /// <summary>
        /// Drop blobs an older Brovan wrote in a format this one can no longer read.
        /// They would otherwise sit there until the size trim evicted them: their key
        /// covers the unicorn build, so a newer Brovan never looks at them again.
        /// </summary>
        private static void DiscardForeignBlobs(string Directory)
        {
            Span<byte> Header = stackalloc byte[8];

            if (brov_abi_version(out uint CurrentAbi) != UCErrors.UC_ERR_OK)
                return;

            foreach (string Path in System.IO.Directory.EnumerateFiles(Directory, "*.bjc"))
            {
                try
                {
                    uint Magic;
                    uint Abi;

                    using (FileStream Stream = File.OpenRead(Path))
                    {
                        if (Stream.Read(Header) != Header.Length)
                            continue;

                        Magic = BitConverter.ToUInt32(Header.Slice(0, 4));
                        Abi = BitConverter.ToUInt32(Header.Slice(4, 4));
                    }

                    if (Magic == BlobMagic && Abi == CurrentAbi)
                        continue;

                    File.Delete(Path);
                    File.Delete(Path + ".inflight");
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }

        /// <summary>
        /// A blob is only trusted when the run that last used it exited cleanly. A bad
        /// block can be reached minutes in, so clearing the marker on a timer would turn
        /// one crash into a boot loop.
        /// </summary>
        private static void DiscardIfPreviousRunDied()
        {
            if (!File.Exists(MarkerPath))
                return;

            if (IsMarkerOwnerAlive())
                return;

            try
            {
                File.Delete(MarkerPath);
                File.Delete(BlobPath);
            }
            catch (IOException)
            {
            }

            Utils.LogError("[jit-cache] previous run did not exit cleanly; discarded the blob.");
        }

        private static bool IsMarkerOwnerAlive()
        {
            try
            {
                string[] Parts = File.ReadAllText(MarkerPath).Split('|');
                if (Parts.Length != 2)
                    return false;

                int Pid = int.Parse(Parts[0], CultureInfo.InvariantCulture);
                long StartTicks = long.Parse(Parts[1], CultureInfo.InvariantCulture);

                using Process Owner = Process.GetProcessById(Pid);
                return Owner.StartTime.Ticks == StartTicks;
            }
            catch (Exception)
            {
                // No such process, or it is a different one that reused the pid.
                return false;
            }
        }

        private static void WriteMarker()
        {
            try
            {
                using Process Self = Process.GetCurrentProcess();
                File.WriteAllText(MarkerPath, Self.Id.ToString(CultureInfo.InvariantCulture) + "|" + Self.StartTime.Ticks.ToString(CultureInfo.InvariantCulture));
            }
            catch (Exception Error)
            {
                Utils.LogError("[jit-cache] could not write the in-flight marker: " + Error.Message);
            }
        }

        private static void ClearMarker()
        {
            try
            {
                if (MarkerPath != null && File.Exists(MarkerPath))
                    File.Delete(MarkerPath);
            }
            catch (IOException)
            {
            }
        }

        private static void TrimCacheDirectory(string Directory)
        {
            DirectoryInfo Info = new DirectoryInfo(Directory);
            FileInfo[] Blobs = Info.GetFiles("*.bjc");
            long Budget = MemoryBudget.CodeCacheDirectoryBytes;
            long Total = 0;

            foreach (FileInfo Blob in Blobs)
                Total += Blob.Length;

            if (Total <= Budget)
                return;

            Array.Sort(Blobs, (a, b) => a.LastWriteTimeUtc.CompareTo(b.LastWriteTimeUtc));
            DateTime Grace = DateTime.UtcNow.AddSeconds(-TrimGraceSeconds);

            foreach (FileInfo Blob in Blobs)
            {
                if (Total <= Budget)
                    break;

                // Another Brovan may be mid-load on a blob it just wrote.
                if (Blob.LastWriteTimeUtc > Grace)
                    continue;

                try
                {
                    long Size = Blob.Length;
                    Blob.Delete();
                    Total -= Size;
                }
                catch (IOException)
                {
                }
            }
        }

        private static string ComputeKey(string GuestImagePath, string HostImagePath)
        {
            ulong Hash = BinaryHelpers.FnvOffsetBasis;

            // GuestImagePath is in the guest namespace and usually does not exist on the
            // host, so the content has to be read through the path Brovan actually opened.
            BinaryHelpers.FnvMixPath(ref Hash, GuestImagePath ?? string.Empty);
            MixFile(ref Hash, HostImagePath);
            MixFile(ref Hash, Path.Combine(AppContext.BaseDirectory, GeneralHelper.IsWindows ? "unicorn.dll" : "libunicorn.so"));
            BinaryHelpers.FnvMixNumber(ref Hash, (ulong)IntPtr.Size);

            // A blob records the reservation it was written against, so each size keeps its own file.
            BinaryHelpers.FnvMixNumber(ref Hash, MemoryBudget.CodeBufferBytes);

            return Hash.ToString("x16", CultureInfo.InvariantCulture);
        }

        private static void MixFile(ref ulong Hash, string Path)
        {
            if (string.IsNullOrEmpty(Path) || !File.Exists(Path))
            {
                BinaryHelpers.FnvMixNumber(ref Hash, 0);
                return;
            }

            FileInfo Info = new FileInfo(Path);
            BinaryHelpers.FnvMixNumber(ref Hash, (ulong)Info.Length);
            BinaryHelpers.FnvMixNumber(ref Hash, (ulong)Info.LastWriteTimeUtc.Ticks);

            // mtime alone has one-second resolution on some filesystems, so take a slice
            // of the content too.
            try
            {
                byte[] Head = new byte[4096];
                using FileStream Stream = File.OpenRead(Path);
                int Read = Stream.Read(Head, 0, Head.Length);
                BinaryHelpers.FnvMixBytes(ref Hash, Head.AsSpan(0, Read));
            }
            catch (IOException)
            {
            }
        }
    }
}
