using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Threading;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// On-disk copies of PE images in memory layout, mapped copy-on-write so image views share pages as on NT.
    /// </summary>
    internal static class WinImageLayoutCache
    {
        private const ulong LayoutVersion = 2;
        private const int TrimGraceSeconds = 60;
        private const ulong MaxImageBytes = 1UL << 30;

        // Copying a small image costs less than mapping it and faulting in most of its pages.
        private const ulong MinImageBytes = 1UL << 20;
        private static readonly TimeSpan RefreshAge = TimeSpan.FromDays(1);

        private const int CopyChunkBytes = 1 << 20;
        private const string WriterExtension = ".writer";
        private const int ClaimAttempts = 100;

        private static readonly bool Disabled = Environment.GetEnvironmentVariable("BROVAN_NO_IMAGE_CACHE") == "1";
        private static readonly bool CopyDisabled = Environment.GetEnvironmentVariable("BROVAN_NO_IMAGE_COPY") == "1";
        private static readonly bool ReportCopies = Environment.GetEnvironmentVariable("BROVAN_DIRECT_MEM_STATS") == "1";
        private static string CacheDirectory;
        private static int FailureReported;
        private static long CopiedImages;
        private static long CopiedBytes;

        /// <summary>
        /// The image bytes one guest process copies instead of mapping from the cache (<see cref="MemoryBudget.ImageCopyBytes"/>).
        /// Image maps of one process run on several workers at once.
        /// </summary>
        internal sealed class CopyAllowance
        {
            private long Taken;

            public bool TryTake(ulong Bytes)
            {
                ulong Limit = MemoryBudget.ImageCopyBytes;
                while (true)
                {
                    long Current = Volatile.Read(ref Taken);
                    if (Bytes > Limit || (ulong)Current > Limit - Bytes)
                        return false;

                    if (Interlocked.CompareExchange(ref Taken, Current + (long)Bytes, Current) == Current)
                        return true;
                }
            }

            public void Return(ulong Bytes)
            {
                if (Bytes != 0)
                    Interlocked.Add(ref Taken, -(long)Bytes);
            }
        }

        private sealed class PendingBuild
        {
            public string Location;
            public GeneralHelper.IO.HostFileStamp Stamp;
            public ulong ImageSize;
            public BinaryEmulator.PeImageExtent[] Extents;
            public string ImagePath;
        }

        private static readonly Queue<PendingBuild> Pending = new Queue<PendingBuild>();
        private static readonly HashSet<string> PendingPaths = new HashSet<string>(StringComparer.Ordinal);
        private static Thread Builder;

        internal sealed unsafe class View : IDisposable
        {
            private MemoryMappedFile Mapping;
            private MemoryMappedViewAccessor Accessor;

            public IntPtr Pointer { get; private set; }

            public SafeFileHandle File { get; private init; }

            // An owned Mapping is disposed with the view, also if the view cannot be made.
            public static View Create(MemoryMappedFile Mapping, long Length, MemoryMappedFileAccess Access, long Offset = 0, bool OwnsMapping = true,
                SafeFileHandle File = null)
            {
                MemoryMappedFile Owned = OwnsMapping ? Mapping : null;
                MemoryMappedViewAccessor Accessor = null;
                try
                {
                    Accessor = Mapping.CreateViewAccessor(Offset, Length, Access);
                    return new View(Owned, Accessor) { File = File };
                }
                catch
                {
                    Accessor?.Dispose();
                    Owned?.Dispose();
                    throw;
                }
            }

            private View(MemoryMappedFile Mapping, MemoryMappedViewAccessor Accessor)
            {
                byte* Base = null;
                Accessor.SafeMemoryMappedViewHandle.AcquirePointer(ref Base);
                this.Mapping = Mapping;
                this.Accessor = Accessor;
                Pointer = (IntPtr)(Base + Accessor.PointerOffset);
            }

            // The view stays mapped until the action ran, also when it is disposed first.
            internal Action TakeFlush(long Offset, long Length)
            {
                SafeMemoryMappedViewHandle Held = Accessor.SafeMemoryMappedViewHandle;
                IntPtr Start = Pointer + (nint)Offset;
                bool Referenced = false;
                Held.DangerousAddRef(ref Referenced);
                return () =>
                {
                    try
                    {
                        GeneralHelper.IO.FlushMappedRange(Start, Length);
                    }
                    finally
                    {
                        Held.DangerousRelease();
                    }
                };
            }

            public void Dispose()
            {
                if (Accessor == null)
                    return;

                Accessor.SafeMemoryMappedViewHandle.ReleasePointer();
                Accessor.Dispose();
                Mapping?.Dispose();
                Accessor = null;
                Mapping = null;
                Pointer = IntPtr.Zero;
            }
        }

        // CopyTaken is the allowance taken when the backend reaches its own memory faster than a view of the cache file: the
        // image is then copied although its cache file exists, and the caller gives the bytes back when the image goes.
        public static View TryOpen(BinaryFile Library, ulong ImageSize, List<BinaryEmulator.PeImageExtent> Extents,
            bool AdoptedStorageMissesFastPath, CopyAllowance Allowance, out ulong CopyTaken)
        {
            CopyTaken = 0;
            if (Disabled || string.IsNullOrEmpty(Library.Location) || ImageSize < MinImageBytes || ImageSize > MaxImageBytes
                || ImageSize > (ulong)MemoryBudget.ImageCacheDirectoryBytes / 4)
                return null;

            foreach (BinaryEmulator.PeImageExtent Extent in Extents)
            {
                if (!Extent.FitsIn(ImageSize))
                    return null;
            }

            string Location = Path.GetFullPath(Library.Location);
            if (!GeneralHelper.IO.TryGetHostFileStamp(Location, out GeneralHelper.IO.HostFileStamp Stamp))
                return null;

            try
            {
                string Directory = ResolveDirectory();
                string ImagePath = Path.Combine(Directory, FilePrefix(Stamp) + "-" + ComputeKey(Library, Location, Stamp, ImageSize) + ".img");
                FileInfo Info = new FileInfo(ImagePath);

                if (!IsWhole(Info, ImageSize))
                {
                    QueueBuild(new PendingBuild { Location = Location, Stamp = Stamp, ImageSize = ImageSize, Extents = Extents.ToArray(), ImagePath = ImagePath });
                    return null;
                }

                if (DateTime.UtcNow - Info.LastWriteTimeUtc > RefreshAge)
                    Info.LastWriteTimeUtc = DateTime.UtcNow;

                if (AdoptedStorageMissesFastPath && !CopyDisabled && Allowance.TryTake(ImageSize))
                {
                    CopyTaken = ImageSize;
                    return null;
                }

                return Open(ImagePath, ImageSize);
            }
            catch (Exception Ex) when (Ex is IOException || Ex is UnauthorizedAccessException)
            {
                ReportFailure(Library.Location, Ex);
                return null;
            }
        }

        // Counts an image that TryOpen sent to the copy path for direct access, once it is loaded.
        public static void NoteCopied(string Location, ulong ImageSize)
        {
            long Images = Interlocked.Increment(ref CopiedImages);
            long Bytes = Interlocked.Add(ref CopiedBytes, (long)ImageSize);
            if (ReportCopies)
                Utils.LogError($"[ImageCache] {Location} copied for direct access: {Images} images, {Bytes >> 20} MB.");
        }

        private static void ReportFailure(string Location, Exception Ex)
        {
            if (Interlocked.Exchange(ref FailureReported, 1) == 0)
                Utils.LogError($"[ImageCache] {Location}: {Ex.Message}. Images are copied instead.");
        }

        private static void QueueBuild(PendingBuild Build)
        {
            lock (Pending)
            {
                if (!PendingPaths.Add(Build.ImagePath))
                    return;

                Pending.Enqueue(Build);
                if (Builder != null)
                {
                    Monitor.Pulse(Pending);
                    return;
                }

                Builder = new Thread(BuildLoop) { IsBackground = true, Name = "BrovanImageCache", Priority = ThreadPriority.BelowNormal };
                Builder.Start();
            }
        }

        private static void BuildLoop()
        {
            while (true)
            {
                PendingBuild Next;
                lock (Pending)
                {
                    while (Pending.Count == 0)
                        Monitor.Wait(Pending);
                    Next = Pending.Dequeue();
                }

                try
                {
                    if (Build(Next))
                        TrimDirectory(Path.GetDirectoryName(Next.ImagePath));
                }
                catch (Exception Ex)
                {
                    ReportFailure(Next.Location, Ex);
                }
                finally
                {
                    lock (Pending)
                        PendingPaths.Remove(Next.ImagePath);
                }
            }
        }

        private static string ResolveDirectory()
        {
            if (CacheDirectory != null)
                return CacheDirectory;

            string Directory = Path.Combine(AppContext.BaseDirectory, ".imagecache");
            System.IO.Directory.CreateDirectory(Directory);
            CacheDirectory = Directory;
            return Directory;
        }

        private static bool IsWhole(FileInfo Image, ulong ImageSize) => Image.Exists && Image.Length == (long)ImageSize;

        private static FileStream TryClaimBuild(string ImagePath)
        {
            try
            {
                return new FileStream(ImagePath + ".claim", FileMode.OpenOrCreate, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);
            }
            catch (Exception Ex) when (Ex is IOException || Ex is UnauthorizedAccessException)
            {
                return null;
            }
        }

        private static string FilePrefix(in GeneralHelper.IO.HostFileStamp Stamp)
        {
            ulong Hash = BinaryHelpers.FnvOffsetBasis;
            BinaryHelpers.FnvMixNumber(ref Hash, Stamp.Volume);
            BinaryHelpers.FnvMixNumber(ref Hash, Stamp.IdLow);
            BinaryHelpers.FnvMixNumber(ref Hash, Stamp.IdHigh);
            return Hash.ToString("x16", CultureInfo.InvariantCulture);
        }

        // NT forgets the image of a file that is opened for writing (MmFlushImageSection), because a write through a view
        // moves no time of the file. The layouts go after the claim, and Build asks for the claim after it made its file.
        internal static IDisposable BeginWriting(in GeneralHelper.IO.HostFileStamp File)
        {
            if (Disabled || !File.IsKnown)
                return null;

            FileStream Claim = null;
            try
            {
                string Directory = ResolveDirectory();
                string Prefix = FilePrefix(File);
                Claim = ClaimWriting(Path.Combine(Directory, Prefix + WriterExtension));
                foreach (FileInfo Layout in new DirectoryInfo(Directory).GetFiles(Prefix + "-*"))
                {
                    if (!TryDelete(Layout))
                        Utils.LogError($"[ImageCache] {Layout.Name} stays, although a view can change its file.");
                }

                return Claim;
            }
            catch (Exception Ex) when (Ex is IOException || Ex is UnauthorizedAccessException)
            {
                Utils.LogError($"[ImageCache] A file that a view can write may keep an old layout: {Ex.Message}");
                return Claim;
            }
        }

        // Shared by all writers of a file. The host lets go of the claim of a process that was ended.
        private static FileStream ClaimWriting(string ClaimPath)
        {
            for (int Attempt = 0; ; Attempt++)
            {
                try
                {
                    FileStream Claim = new FileStream(ClaimPath, FileMode.OpenOrCreate, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1);
                    if (File.Exists(ClaimPath))
                        return Claim;

                    // HasWriter removed the name between the open and its lock.
                    Claim.Dispose();
                }
                catch (IOException) when (Attempt < ClaimAttempts)
                {
                    Thread.Sleep(1);
                }
            }
        }

        // True while a writer holds the claim. What an ended writer left is removed.
        private static bool HasWriter(string ClaimPath)
        {
            try
            {
                using FileStream Claim = new FileStream(ClaimPath, FileMode.Open, FileAccess.Read, FileShare.None, 1, FileOptions.DeleteOnClose);
                return false;
            }
            catch (FileNotFoundException)
            {
                return false;
            }
            catch (Exception Ex) when (Ex is IOException || Ex is UnauthorizedAccessException)
            {
                return true;
            }
        }

        private static bool Build(PendingBuild Job)
        {
            // The processes of one program miss its images together, and one build serves them all.
            using FileStream Claim = TryClaimBuild(Job.ImagePath);
            if (Claim == null || IsWhole(new FileInfo(Job.ImagePath), Job.ImageSize))
                return false;

            string TempPath = Job.ImagePath + "." + Environment.ProcessId.ToString(CultureInfo.InvariantCulture) + ".tmp";
            byte[] Buffer = ArrayPool<byte>.Shared.Rent(CopyChunkBytes);
            try
            {
                using FileStream Source = new FileStream(Job.Location, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.SequentialScan);
                using FileStream Target = new FileStream(TempPath, FileMode.Create, FileAccess.Write, FileShare.Delete);
                if (HasWriter(Path.Combine(Path.GetDirectoryName(Job.ImagePath), FilePrefix(Job.Stamp) + WriterExtension)))
                {
                    File.Delete(TempPath);
                    return false;
                }

                Target.SetLength((long)Job.ImageSize);

                foreach (BinaryEmulator.PeImageExtent Extent in Job.Extents)
                {
                    Source.Position = Extent.RawOffset;
                    Target.Position = (long)Extent.Rva;
                    for (ulong Done = 0; Done < Extent.Size;)
                    {
                        int Wanted = (int)Math.Min((ulong)CopyChunkBytes, Extent.Size - Done);
                        int Read = Source.Read(Buffer, 0, Wanted);
                        if (Read <= 0)
                            throw new IOException("The image file ended inside a section.");

                        Target.Write(Buffer, 0, Read);
                        Done += (ulong)Read;
                    }
                }
            }
            catch
            {
                File.Delete(TempPath);
                throw;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Buffer);
            }

            if (!GeneralHelper.IO.TryGetHostFileStamp(Job.Location, out GeneralHelper.IO.HostFileStamp After) || After != Job.Stamp)
            {
                File.Delete(TempPath);
                return false;
            }

            try
            {
                File.Move(TempPath, Job.ImagePath, true);
            }
            catch (FileNotFoundException)
            {
                // BeginWriting removed it.
                return false;
            }
            catch (Exception Ex) when (Ex is IOException || Ex is UnauthorizedAccessException)
            {
                // Another Brovan may have the layout mapped.
                File.Delete(TempPath);
                if (new FileInfo(Job.ImagePath).Length != (long)Job.ImageSize)
                    throw;
            }

            return true;
        }

        private static View Open(string ImagePath, ulong ImageSize)
        {
            FileStream Stream = new FileStream(ImagePath, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            MemoryMappedFile Mapping;
            try
            {
                Mapping = MemoryMappedFile.CreateFromFile(Stream, null, 0, MemoryMappedFileAccess.CopyOnWrite, HandleInheritability.None, false);
            }
            catch
            {
                Stream.Dispose();
                throw;
            }

            return View.Create(Mapping, (long)ImageSize, MemoryMappedFileAccess.CopyOnWrite, File: Stream.SafeFileHandle);
        }

        private static void TrimDirectory(string Directory)
        {
            DirectoryInfo Info = new DirectoryInfo(Directory);
            DateTime Grace = DateTime.UtcNow.AddSeconds(-TrimGraceSeconds);

            foreach (FileInfo Temp in Info.GetFiles("*.tmp"))
            {
                if (Temp.LastWriteTimeUtc <= Grace)
                    TryDelete(Temp);
            }

            foreach (FileInfo Claim in Info.GetFiles("*" + WriterExtension))
                HasWriter(Claim.FullName);

            GeneralHelper.IO.TrimToBudget(GeneralHelper.IO.FilesToTrim(Directory, "*.img"), MemoryBudget.ImageCacheDirectoryBytes,
                TimeSpan.FromSeconds(TrimGraceSeconds), static Image => TryDelete(new FileInfo(Image.Path)));
        }

        private static bool TryDelete(FileInfo File)
        {
            try
            {
                File.Delete();
                return true;
            }
            catch (Exception Ex) when (Ex is IOException || Ex is UnauthorizedAccessException)
            {
                return false;
            }
        }

        private static string ComputeKey(BinaryFile Library, string Location, GeneralHelper.IO.HostFileStamp Stamp, ulong ImageSize)
        {
            ulong Hash = BinaryHelpers.FnvOffsetBasis;

            BinaryHelpers.FnvMixPath(ref Hash, Location);
            BinaryHelpers.FnvMixNumber(ref Hash, LayoutVersion);
            BinaryHelpers.FnvMixNumber(ref Hash, Stamp.Volume);
            BinaryHelpers.FnvMixNumber(ref Hash, Stamp.IdLow);
            BinaryHelpers.FnvMixNumber(ref Hash, Stamp.IdHigh);
            BinaryHelpers.FnvMixNumber(ref Hash, (ulong)Stamp.ChangeTime);
            BinaryHelpers.FnvMixNumber(ref Hash, (ulong)Stamp.WriteTime);
            BinaryHelpers.FnvMixNumber(ref Hash, (ulong)Stamp.Size);
            BinaryHelpers.FnvMixNumber(ref Hash, (ulong)Library.BinarySize);
            BinaryHelpers.FnvMixNumber(ref Hash, ImageSize);

            ReadOnlySpan<byte> Data = Library.GetBinaryData();
            BinaryHelpers.FnvMixBytes(ref Hash, Data.Slice(0, Math.Min(Data.Length, 4096)));

            return Hash.ToString("x16", CultureInfo.InvariantCulture);
        }
    }
}
