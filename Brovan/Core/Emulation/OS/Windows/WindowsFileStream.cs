using System;
using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// Provides overlay-backed Windows file IO where writes always materialize into the Windows VFS and reads prefer the VFS before falling back to an allowed host file.
    /// </summary>
    public sealed class WindowsFileStream : Stream
    {
        private const FileShare ShareMode = FileShare.ReadWrite | FileShare.Delete;

        private long PositionValue;

        private readonly object HandleLock = new object();
        private SafeFileHandle CachedHandle;
        private string CachedHandlePath;
        private bool CachedHandleWritable;
        private bool CachedHandleReadable;
        private bool CachedHandleInReadLayer;
        private HostFileReadLease? ReadLease;
        private EventWaitHandle? ReadEvent;

        // The VFS write copy only appears when this layer materializes it, so both host probes are memoized
        // per stream and dropped whenever anything reshapes the sandbox.
        private static int VfsProbeVersion;
        private int WriteProbeVersion = -1;
        private int ReadProbeVersion = -1;
        private bool WriteProbeIsFile;
        private bool WriteProbeIsDirectory;
        private FileAttributes WriteProbeAttributes;
        private bool ReadProbeIsFile;
        private bool ReadProbeIsDirectory;
        private FileAttributes ReadProbeAttributes;

        private int LookupVersion = -1;
        private GeneralHelper.IO.HostEntryKind WriteLookupKind;
        private GeneralHelper.IO.HostEntryKind ReadLookupKind;

        // The name went or names another file, and the handle that is open here is all that is left of this one.
        private bool Nameless;

        private readonly LayerPaths Paths;
        private string CheckedReadPath;
        private string CheckedWritePath;

        public string GuestPath { get; }
        public string ReadHostPath => CheckedReadPath ?? (CheckedReadPath = Paths.GetRead(WriteProbeFoundNothing));
        public string WriteHostPath => CheckedWritePath ?? (CheckedWritePath = Paths.GetWrite());

        private WindowsFileStream(string GuestPath, LayerPaths Paths)
        {
            this.GuestPath = GuestPath ?? string.Empty;
            this.Paths = Paths;
        }

        // The host paths of one guest path, for all its streams.
        private sealed class LayerPaths
        {
            private readonly string GuestPath;
            private string WritePath;
            private string ReadPath;
            private bool ReadIsWrite;
            private bool FolderIsDirect;

            // Only to ask whether something is there.
            internal readonly string UncheckedWrite;

            internal LayerPaths(string GuestPath)
            {
                this.GuestPath = GuestPath;
                UncheckedWrite = GeneralHelper.IO.GetUncheckedVirtualHostPath(GuestPath) ?? string.Empty;
            }

            internal LayerPaths(string ReadPath, string WritePath)
            {
                this.ReadPath = ReadPath ?? string.Empty;
                this.WritePath = WritePath ?? string.Empty;
                UncheckedWrite = this.WritePath;
                ReadIsWrite = UncheckedWrite.Length != 0 && string.Equals(this.ReadPath, UncheckedWrite, StringComparison.Ordinal);
            }

            internal string GetWrite()
            {
                if (WritePath != null)
                    return WritePath;

                string Checked = GeneralHelper.IO.CheckVirtualHostPath(UncheckedWrite, out bool Missing) ?? string.Empty;
                if (!Missing)
                    WritePath = Checked;
                return Checked;
            }

            // False when a link is on the way to what the unchecked path led to. For an entry that is no link itself, and for a missing
            // name in a folder that is there, the way is that folder. A Unix host shares no checked folders between paths, so each path
            // is checked by itself there.
            internal bool IsDirect(GeneralHelper.IO.HostEntryKind Kind, FileAttributes Attributes)
            {
                bool Plain = Kind is GeneralHelper.IO.HostEntryKind.File or GeneralHelper.IO.HostEntryKind.Directory && (Attributes & FileAttributes.ReparsePoint) == 0;
                if (GeneralHelper.IsWindows && (Plain || Kind == GeneralHelper.IO.HostEntryKind.Missing))
                {
                    if (!FolderIsDirect)
                    {
                        string Folder = Path.GetDirectoryName(UncheckedWrite);
                        FolderIsDirect = string.Equals(GeneralHelper.IO.CheckVirtualHostPath(Folder, out bool Missing), Folder, StringComparison.Ordinal) && !Missing;
                    }

                    if (FolderIsDirect)
                    {
                        if (Plain)
                            WritePath = UncheckedWrite;
                        return true;
                    }

                    if (!Plain)
                        return false;
                }

                return string.Equals(GetWrite(), UncheckedWrite, StringComparison.Ordinal);
            }

            // A store that was just seen to hold nothing is not asked again.
            internal string GetRead(bool WriteStoreIsEmpty)
            {
                if (ReadPath != null)
                    return ReadPath;
                if (ReadIsWrite)
                    return GetWrite();

                string Resolved = GeneralHelper.IO.ResolveHostPath(GuestPath, BinaryFormat.PE, FreezeSystemCopy: true,
                    MissingVirtualPath: WriteStoreIsEmpty ? UncheckedWrite : null);
                if (string.IsNullOrEmpty(Resolved))
                    return string.Empty;

                if (!GeneralHelper.IO.IsGuestWritable(Resolved))
                    ReadPath = Resolved;
                else
                    ReadIsWrite = string.Equals(Resolved, UncheckedWrite, StringComparison.Ordinal) || string.Equals(Resolved, GetWrite(), StringComparison.Ordinal);
                return Resolved;
            }

            internal bool ReadsWrite(bool WriteStoreIsEmpty)
            {
                if (ReadPath == null && !ReadIsWrite)
                    GetRead(WriteStoreIsEmpty);
                return ReadIsWrite;
            }
        }

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => true;

        public override long Length
        {
            get
            {
                lock (HandleLock)
                {
                    SafeFileHandle Handle = AcquireReadHandle();
                    return Handle == null ? 0 : RandomAccess.GetLength(Handle);
                }
            }
        }

        /// <summary>
        /// Reads the metadata through the host handle this stream already holds for its effective file or
        /// directory. Returns false when there is no such handle, and nothing is opened for it.
        /// </summary>
        public bool TryGetHandleMetadata(out FileAttributes Attributes, out long CreationTime, out long LastAccessTime, out long LastWriteTime, out long Length, out long AllocationSize)
        {
            lock (HandleLock)
            {
                if (CachedHandle == null || !string.Equals(CachedHandlePath, EffectiveReadHostPath, StringComparison.Ordinal))
                {
                    Attributes = 0;
                    CreationTime = 0;
                    LastAccessTime = 0;
                    LastWriteTime = 0;
                    Length = 0;
                    AllocationSize = -1;
                    return false;
                }

                return GeneralHelper.IO.TryGetHandleMetadata(CachedHandle, out Attributes, out CreationTime, out LastAccessTime, out LastWriteTime, out Length, out AllocationSize);
            }
        }

        // The identity of the host file this stream already holds open for its effective path. False when it holds none.
        internal bool TryGetHandleIdentity(out ulong Volume, out ulong IdLow, out ulong IdHigh)
        {
            lock (HandleLock)
            {
                if (CachedHandle == null || !string.Equals(CachedHandlePath, EffectiveReadHostPath, StringComparison.Ordinal))
                {
                    Volume = 0;
                    IdLow = 0;
                    IdHigh = 0;
                    return false;
                }

                return GeneralHelper.IO.TryGetHandleIdentity(CachedHandle, out Volume, out IdLow, out IdHigh);
            }
        }

        internal unsafe bool TryAcquireReadLease(int* Guard, [NotNullWhen(true)] out HostFileReadLease? Lease, out long Length, out long AllocationSize)
        {
            Lease = null;
            Length = 0;
            AllocationSize = 0;
            lock (HandleLock)
            {
                DropReadLease();
                if (AcquireReadHandle() == null || CachedHandleWritable
                    || (GeneralHelper.IsWindows && !TryReopenCachedHandle(NativeWinImports.FileFlagOverlapped)))
                    return false;

                Lease = HostFileReadLease.TryAcquire(CachedHandle, Guard);
                if (Lease != null && GeneralHelper.IO.TryGetHandleMetadata(CachedHandle, out _, out _, out _, out _, out Length, out AllocationSize)
                    && Length >= 0 && AllocationSize >= 0 && Lease.IsValid)
                {
                    ReadLease = Lease;
                    return true;
                }

                Lease?.Dispose();
                Lease = null;
                if (GeneralHelper.IsWindows)
                    RestoreSynchronousReadHandle();
                return false;
            }
        }

        private void DropReadLease()
        {
            ReadLease?.Revoke();
            ReadLease = null;
        }

        public override long Position
        {
            get => PositionValue;
            set
            {
                if (value < 0)
                    throw new ArgumentOutOfRangeException(nameof(value));

                PositionValue = value;
            }
        }

        private void ProbeWriteStore()
        {
            if (WriteProbeVersion != Volatile.Read(ref VfsProbeVersion))
                QueryWriteStore(out _);
        }

        private void ProbeReadStore()
        {
            int Version = Volatile.Read(ref VfsProbeVersion);
            if (ReadProbeVersion == Version)
                return;

            if ((WriteProbeFoundNothing && ReadsWriteStore) || string.IsNullOrWhiteSpace(ReadHostPath))
            {
                ReadProbeIsFile = false;
                ReadProbeIsDirectory = false;
                ReadProbeAttributes = 0;
            }
            else
            {
                GeneralHelper.IO.ProbeHostEntry(ReadHostPath, out ReadProbeIsFile, out ReadProbeIsDirectory, out ReadProbeAttributes);
            }

            ReadProbeVersion = Version;
        }

        private bool WriteProbeFoundNothing => WriteProbeVersion == Volatile.Read(ref VfsProbeVersion) && !WriteProbeIsFile && !WriteProbeIsDirectory;

        /// <summary>
        /// Describes the entry in the write store, and settles its probe. The kind tells about a missing entry what
        /// <see cref="GeneralHelper.IO.QueryHostEntry"/> tells.
        /// </summary>
        internal GeneralHelper.IO.HostEntryKind QueryWriteStore(out GeneralHelper.IO.HostEntryData Data)
        {
            int Version = Volatile.Read(ref VfsProbeVersion);
            GeneralHelper.IO.HostEntryKind Kind = GeneralHelper.IO.QueryHostEntry(Paths.UncheckedWrite, out Data);

            // Unix follows every link of the path itself, so Unknown means missing there.
            bool Nothing = Kind == GeneralHelper.IO.HostEntryKind.MissingPath || (Kind == GeneralHelper.IO.HostEntryKind.Unknown && !GeneralHelper.IsWindows);
            if (!Nothing && !Paths.IsDirect(Kind, Data.Attributes))
                Kind = GeneralHelper.IO.QueryHostEntry(WriteHostPath, out Data);

            SettleWriteProbe(Kind == GeneralHelper.IO.HostEntryKind.File, Kind == GeneralHelper.IO.HostEntryKind.Directory, Data.Attributes, Version);
            return Kind;
        }

        private void SettleWriteProbe(bool IsFile, bool IsDirectory, FileAttributes Attributes, int Version)
        {
            WriteProbeIsFile = IsFile;
            WriteProbeIsDirectory = IsDirectory;
            WriteProbeAttributes = Attributes;
            WriteProbeVersion = Version;

            // An open file stays the same file when its name goes away and another store has that name too.
            if ((IsFile || IsDirectory) && CheckedReadPath == null)
                CheckedReadPath = WriteHostPath;
        }

        // Another stream can hold a probe for the same path, so materializing a write copy has to reach all of them.
        private static void DropStoreProbes() => Interlocked.Increment(ref VfsProbeVersion);

        internal static int ProbeVersion => Volatile.Read(ref VfsProbeVersion);

        internal static event Action<string> HostFileChanging;

        // The view holds the host file open until it is disposed. Null with a nonzero Length means the file is shorter than
        // MinLength.
        internal WinImageLayoutCache.View TryMapReadView(long MaxLength, long MinLength, out long Length)
        {
            lock (HandleLock)
            {
                SafeFileHandle Handle = AcquireReadHandle();
                Length = Handle == null ? 0 : Math.Min(RandomAccess.GetLength(Handle), MaxLength);
                if (Length <= 0 || Length < MinLength)
                    return null;

                MemoryMappedFile Map = MemoryMappedFile.CreateFromFile(Handle, null, 0, MemoryMappedFileAccess.Read, HandleInheritability.None, true);
                return WinImageLayoutCache.View.Create(Map, Length, MemoryMappedFileAccess.Read);
            }
        }

        // On a host without the system files a guest path that nothing holds reads from the write store too.
        internal bool ReadsWriteStore => CheckedReadPath == null
            ? Paths.ReadsWrite(WriteProbeFoundNothing)
            : CheckedReadPath.Length != 0 && string.Equals(CheckedReadPath, WriteHostPath, StringComparison.Ordinal);

        public string EffectiveReadHostPath
        {
            get
            {
                if (Nameless)
                    return WriteHostPath;

                ProbeWriteStore();
                return WriteProbeIsFile || WriteProbeIsDirectory ? WriteHostPath : ReadHostPath;
            }
        }

        public bool ExistsAsFile
        {
            get
            {
                if (Nameless)
                    return true;

                ProbeWriteStore();
                if (WriteProbeIsFile)
                    return true;

                if (WriteProbeIsDirectory)
                    return false;

                ProbeReadStore();
                return ReadProbeIsFile;
            }
        }

        // NT keeps an open file readable after another process deletes its name.
        internal bool HoldsReadableFile
        {
            get
            {
                lock (HandleLock)
                    return HoldsWriteStoreFile || (CachedHandle != null && CachedHandleReadable && string.Equals(CachedHandlePath, EffectiveReadHostPath, StringComparison.Ordinal));
            }
        }

        public bool IsReadOnly
        {
            get
            {
                ProbeWriteStore();
                if (WriteProbeIsFile || WriteProbeIsDirectory)
                    return (WriteProbeAttributes & FileAttributes.ReadOnly) != 0;

                ProbeReadStore();
                return (ReadProbeAttributes & FileAttributes.ReadOnly) != 0;
            }
        }

        private const FileAttributes SettableAttributes =
            FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System | FileAttributes.Archive;

        /// <summary>
        /// Stores the settable FILE_BASIC_INFORMATION attributes on the VFS copy, materializing it first so the
        /// read layer is never changed. Returns false when there is nothing to apply them to.
        /// </summary>
        public bool TryApplyAttributes(FileAttributes Attributes)
        {
            if (string.IsNullOrWhiteSpace(WriteHostPath))
                return false;

            FileAttributes Wanted = Attributes & SettableAttributes;
            if (Nameless)
                return TryApplyHandleAttributes(Wanted);

            try
            {
                string ReadPath = EffectiveReadHostPath;
                if (string.IsNullOrWhiteSpace(ReadPath))
                    return false;

                // Skip materializing the VFS copy when the entry already carries these attributes.
                if ((File.GetAttributes(ReadPath) & SettableAttributes) == Wanted)
                    return true;
            }
            catch
            {
                return false;
            }

            try
            {
                if (ExistsAsDirectory)
                {
                    Directory.CreateDirectory(WriteHostPath);
                }
                else if (ExistsAsFile)
                {
                    lock (HandleLock)
                    {
                        CloseCachedHandle();
                        EnsureWriteStore(true);
                    }
                }
                else
                {
                    return false;
                }

                FileAttributes Current = File.GetAttributes(WriteHostPath);
                File.SetAttributes(WriteHostPath, (Current & ~SettableAttributes) | Wanted);
                DropStoreProbes();
                return true;
            }
            catch
            {
                return false;
            }
        }

        private bool TryApplyHandleAttributes(FileAttributes Wanted)
        {
            try
            {
                lock (HandleLock)
                {
                    if (CachedHandle == null)
                        return false;

                    File.SetAttributes(CachedHandle, (File.GetAttributes(CachedHandle) & ~SettableAttributes) | Wanted);
                    return true;
                }
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[WindowsFileStream] attributes on the open handle of {GuestPath}: {Error.Message}");
                return false;
            }
        }

        // A zero field leaves that timestamp alone. -1 means "stop updating it", which the VFS cannot express.
        public bool TryApplyTimes(long CreationTime, long LastAccessTime, long LastWriteTime)
        {
            if (CreationTime <= 0 && LastAccessTime <= 0 && LastWriteTime <= 0)
                return true;

            if (string.IsNullOrWhiteSpace(WriteHostPath))
                return false;

            lock (HandleLock)
            {
                if (HoldsWriteHandle && TrySetHandleTimes(CachedHandle, CreationTime, LastAccessTime, LastWriteTime))
                    return true;
                if (Nameless)
                    return false;
            }

            try
            {
                bool Directory = ExistsAsDirectory;
                if (Directory)
                {
                    System.IO.Directory.CreateDirectory(WriteHostPath);
                }
                else if (ExistsAsFile)
                {
                    lock (HandleLock)
                    {
                        CloseCachedHandle();
                        EnsureWriteStore(true);
                    }
                }
                else
                {
                    return false;
                }

                if (CreationTime > 0)
                    SetTime(Directory, WriteHostPath, CreationTime, System.IO.File.SetCreationTimeUtc, System.IO.Directory.SetCreationTimeUtc);
                if (LastAccessTime > 0)
                    SetTime(Directory, WriteHostPath, LastAccessTime, System.IO.File.SetLastAccessTimeUtc, System.IO.Directory.SetLastAccessTimeUtc);
                if (LastWriteTime > 0)
                    SetTime(Directory, WriteHostPath, LastWriteTime, System.IO.File.SetLastWriteTimeUtc, System.IO.Directory.SetLastWriteTimeUtc);

                DropStoreProbes();
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static readonly long MaxHostFileTime = DateTime.MaxValue.ToFileTimeUtc();

        private bool TrySetHandleTimes(SafeFileHandle Handle, long CreationTime, long LastAccessTime, long LastWriteTime)
        {
            if (CreationTime > MaxHostFileTime || LastAccessTime > MaxHostFileTime || LastWriteTime > MaxHostFileTime)
                return false;

            try
            {
                if (CreationTime > 0)
                    File.SetCreationTimeUtc(Handle, DateTime.FromFileTimeUtc(CreationTime));
                if (LastAccessTime > 0)
                    File.SetLastAccessTimeUtc(Handle, DateTime.FromFileTimeUtc(LastAccessTime));
                if (LastWriteTime > 0)
                    File.SetLastWriteTimeUtc(Handle, DateTime.FromFileTimeUtc(LastWriteTime));

                return true;
            }
            catch (Exception Ex) when (Ex is IOException || Ex is UnauthorizedAccessException)
            {
                Brovan.Core.Helpers.Utils.LogError($"[WindowsFileStream] times on the open handle of {GuestPath}: {Ex.Message}");
                return false;
            }
        }

        private static void SetTime(bool Directory, string HostPath, long FileTime, Action<string, DateTime> FileSetter, Action<string, DateTime> DirectorySetter)
        {
            DateTime Value = DateTime.FromFileTimeUtc(FileTime);
            if (Directory)
                DirectorySetter(HostPath, Value);
            else
                FileSetter(HostPath, Value);
        }

        public bool ExistsAsDirectory
        {
            get
            {
                if (Nameless)
                    return false;

                ProbeWriteStore();
                if (WriteProbeIsDirectory)
                    return true;

                if (WriteProbeIsFile)
                    return false;

                ProbeReadStore();
                return ReadProbeIsDirectory;
            }
        }

        // The overlay shadows the read layer rather than replacing it, so both have to be checked.
        public bool IsDirectoryEmpty
        {
            get
            {
                foreach (string Candidate in new[] { WriteHostPath, ReadHostPath })
                {
                    if (string.IsNullOrWhiteSpace(Candidate))
                        continue;

                    try
                    {
                        if (!Directory.Exists(Candidate))
                            continue;

                        foreach (string Unused in Directory.EnumerateFileSystemEntries(Candidate))
                            return false;
                    }
                    catch
                    {
                    }
                }

                return true;
            }
        }

        private static readonly GeneralHelper.IO.PathCache<LayerPaths> GuestPathCache = new(StringComparer.OrdinalIgnoreCase);
        private static readonly GeneralHelper.IO.PathCache<LayerPaths> RedirectedGuestPathCache = new(StringComparer.OrdinalIgnoreCase);

        public static void InvalidateGuestPathCache()
        {
            // The guest paths keep results of the link cache, so they go last.
            GeneralHelper.IO.InvalidateSandboxLinkCache();
            DropGuestPaths();
        }

        private static void DropGuestPaths()
        {
            Interlocked.Increment(ref VfsProbeVersion);
            GuestPathCache.Clear();
            RedirectedGuestPathCache.Clear();
        }

        /// <summary>
        /// Invalidates what a removed or renamed host entry can change. The guest cannot create a host link, so a
        /// plain file that goes away changes no link walk and the sandbox caches stay.
        /// </summary>
        public static void InvalidateRemovedEntry(FileAttributes Attributes)
        {
            if ((Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            {
                InvalidateGuestPathCache();
                return;
            }

            DropGuestPaths();
        }

        public static WindowsFileStream FromGuestPath(string GuestPath, bool CreateWriteDirectories = false, bool NativeSystemView = false)
        {
            if (CreateWriteDirectories || NativeSystemView || GuestPath == null)
                return new WindowsFileStream(GuestPath, new LayerPaths(
                    GeneralHelper.IO.ResolveHostPath(GuestPath, BinaryFormat.PE, false, false, NativeSystemView, FreezeSystemCopy: true),
                    GeneralHelper.IO.ResolveVirtualHostPath(GuestPath, BinaryFormat.PE, CreateWriteDirectories, FreezeSystemCopy: true)));

            GeneralHelper.IO.PathCache<LayerPaths> Cache = GeneralHelper.IO.Wow64FileRedirect ? RedirectedGuestPathCache : GuestPathCache;
            if (!Cache.TryGetValue(GuestPath, out LayerPaths Paths))
            {
                int Version = Volatile.Read(ref VfsProbeVersion);
                Paths = new LayerPaths(GuestPath);
                if (Paths.UncheckedWrite.Length != 0)
                    Cache.Add(GuestPath, Paths, ref VfsProbeVersion, Version);
            }

            return new WindowsFileStream(GuestPath, Paths);
        }

        public byte[] ReadAllBytes()
        {
            return File.ReadAllBytes(GetReadableFilePath());
        }

        public void WriteAllBytes(byte[] Data)
        {
            ValidateBuffer(Data, 0, Data.Length);
            Truncate(true);
            if (Data.Length != 0)
                WriteAt(0, Data);
            PositionValue = Data.Length;
        }

        public void CopyFrom(WindowsFileStream Source, bool Replace)
        {
            string SourcePath = Source.GetReadableFilePath();
            PlaceStoreFile(GuestPath, WriteHostPath, Replace, Staged => File.Copy(SourcePath, Staged));
        }

        internal static void PlaceStoreFile(string GuestPath, string HostPath, bool Replace, Action<string> Write)
        {
            EnsureParentExists(HostPath);
            HostFileChanging?.Invoke(GuestPath);
            GeneralHelper.IO.PlaceHostFile(HostPath, Replace, Write);
            DropStoreProbes();
        }

        public bool TryReadAllBytes(out byte[] Data)
        {
            try
            {
                Data = ReadAllBytes();
                return true;
            }
            catch
            {
                Data = null;
                return false;
            }
        }

        public override void Flush() => TakeFlush()?.Invoke();

        internal Action? TakeFlush()
        {
            if (string.IsNullOrWhiteSpace(WriteHostPath))
                return null;

            lock (HandleLock)
            {
                if (!HoldsWriteHandle)
                {
                    if (!File.Exists(WriteHostPath))
                        return null;

                    AcquireWriteHandle();
                }

                return GeneralHelper.IO.TakeFlush(CachedHandle);
            }
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int BytesRead = ReadAt(PositionValue, buffer, offset, count);
            PositionValue += BytesRead;
            return BytesRead;
        }

        public int ReadAt(long position, byte[] buffer, int offset, int count)
        {
            if (position < 0)
                throw new ArgumentOutOfRangeException(nameof(position));

            ValidateBuffer(buffer, offset, count);
            return ReadAt(position, buffer.AsSpan(offset, count));
        }

        public int ReadAt(long position, Span<byte> buffer)
        {
            if (position < 0)
                throw new ArgumentOutOfRangeException(nameof(position));

            lock (HandleLock)
            {
                SafeFileHandle Handle = AcquireReadHandle();
                if (Handle == null)
                    throw new FileNotFoundException(GuestPath);

                if (GeneralHelper.IsWindows && Handle.IsAsync)
                {
                    if (ReadLease is { IsValid: false })
                    {
                        RestoreSynchronousReadHandle();
                        Handle = CachedHandle;
                    }
                    if (Handle.IsAsync)
                        return ReadOverlapped(Handle, buffer, position);
                }
                return RandomAccess.Read(Handle, buffer, position);
            }
        }

        [SupportedOSPlatform("windows")]
        private void RestoreSynchronousReadHandle()
        {
            DropReadLease();
            if (CachedHandle != null && CachedHandle.IsAsync)
                TryReopenCachedHandle(0);
        }

        [SupportedOSPlatform("windows")]
        private bool TryReopenCachedHandle(uint Flags)
        {
            SafeFileHandle Reopened = NativeWinImports.ReOpenFile(CachedHandle, NativeWinImports.GenericRead, ShareMode, Flags);
            if (Reopened.IsInvalid)
            {
                Reopened.Dispose();
                return false;
            }

            SafeFileHandle Previous = CachedHandle;
            CachedHandle = Reopened;
            Previous.Dispose();
            ReadEvent?.Dispose();
            ReadEvent = null;
            return true;
        }

        [SupportedOSPlatform("windows")]
        private unsafe int ReadOverlapped(SafeFileHandle Handle, Span<byte> Buffer, long Position)
        {
            if (Buffer.IsEmpty)
                return 0;

            ReadEvent ??= new EventWaitHandle(false, EventResetMode.ManualReset);
            NativeOverlapped Overlapped = new()
            {
                OffsetLow = (int)Position,
                OffsetHigh = (int)(Position >> 32),
                EventHandle = GeneralHelper.IO.OverlappedEvent(ReadEvent)
            };
            try
            {
                fixed (byte* Data = Buffer)
                {
                    bool Completed = NativeWinImports.ReadFile(Handle, Data, (uint)Buffer.Length, IntPtr.Zero, &Overlapped);
                    int Error = Completed ? 0 : Marshal.GetLastPInvokeError();
                    if (Completed || Error == NativeWinImports.ErrorIoPending)
                    {
                        if (NativeWinImports.GetOverlappedResult(Handle.DangerousGetHandle(), (IntPtr)(&Overlapped), out uint BytesRead, true))
                            return (int)BytesRead;
                        Error = Marshal.GetLastPInvokeError();
                        if (Overlapped.InternalLow == (IntPtr)NativeWinImports.StatusPending)
                        {
                            NativeWinImports.CancelIoEx(Handle.DangerousGetHandle(), (IntPtr)(&Overlapped));
                            NativeWinImports.GetOverlappedResult(Handle.DangerousGetHandle(), (IntPtr)(&Overlapped), out _, true);
                            if (Overlapped.InternalLow == (IntPtr)NativeWinImports.StatusPending)
                                Environment.FailFast("A host file read did not finish after cancellation.");
                        }
                    }
                    if (Error == NativeWinImports.ErrorHandleEof)
                        return 0;
                    throw new IOException(new Win32Exception(Error).Message, unchecked((int)0x80070000) | Error);
                }
            }
            finally
            {
                GC.KeepAlive(Handle);
                GC.KeepAlive(ReadEvent);
            }
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            WriteAt(PositionValue, buffer, offset, count);
            PositionValue += count;
        }

        public void WriteAt(long position, byte[] buffer, int offset, int count)
        {
            if (position < 0)
                throw new ArgumentOutOfRangeException(nameof(position));

            ValidateBuffer(buffer, offset, count);
            WriteAt(position, buffer.AsSpan(offset, count));
        }

        public void WriteAt(long position, ReadOnlySpan<byte> buffer)
        {
            if (position < 0)
                throw new ArgumentOutOfRangeException(nameof(position));

            HostFileChanging?.Invoke(GuestPath);
            lock (HandleLock)
            {
                RandomAccess.Write(AcquireWriteHandle(), buffer, position);
            }
        }

        // Another process can have made the copy that this write goes to, so the length comes from the write handle.
        internal long GetAppendOffset()
        {
            lock (HandleLock)
                return RandomAccess.GetLength(AcquireWriteHandle());
        }

        public void WriteAppend(byte[] buffer, int offset, int count)
        {
            ValidateBuffer(buffer, offset, count);

            HostFileChanging?.Invoke(GuestPath);
            lock (HandleLock)
            {
                SafeFileHandle Handle = AcquireWriteHandle();
                long End = RandomAccess.GetLength(Handle);
                RandomAccess.Write(Handle, buffer.AsSpan(offset, count), End);
                PositionValue = End + count;
            }
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            long BaseOffset = origin switch
            {
                SeekOrigin.Begin => 0,
                SeekOrigin.Current => PositionValue,
                SeekOrigin.End => Length,
                _ => throw new ArgumentOutOfRangeException(nameof(origin))
            };

            long NewPosition = checked(BaseOffset + offset);
            if (NewPosition < 0)
                throw new IOException("Negative seek offset.");

            PositionValue = NewPosition;
            return PositionValue;
        }

        public override void SetLength(long value)
        {
            if (value < 0)
                throw new ArgumentOutOfRangeException(nameof(value));

            HostFileChanging?.Invoke(GuestPath);
            lock (HandleLock)
            {
                GeneralHelper.IO.SetFileLength(AcquireWriteHandle(), value);
            }

            if (PositionValue > value)
                PositionValue = value;
        }

        public void Truncate(bool Exists)
        {
            if (!WriteParentKnownToExist)
                EnsureWriteParentExists();

            HostFileChanging?.Invoke(GuestPath);
            lock (HandleLock)
            {
                CloseCachedHandle();
                SafeFileHandle Handle = File.OpenHandle(WriteHostPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, ShareMode);
                try
                {
                    // A length set on a new file would count as a change of it.
                    if (Exists || RandomAccess.GetLength(Handle) != 0)
                        GeneralHelper.IO.SetFileLength(Handle, 0);
                }
                catch
                {
                    Handle.Dispose();
                    throw;
                }

                CachedHandle = Handle;
                CachedHandlePath = WriteHostPath;
                CachedHandleWritable = true;
                CachedHandleReadable = true;
            }

            PositionValue = 0;
            DropStoreProbes();
        }

        public void CreateDirectory()
        {
            if (string.IsNullOrWhiteSpace(WriteHostPath))
                throw new UnauthorizedAccessException("No Windows VFS write path is available.");

            if (File.Exists(WriteHostPath))
                throw new IOException("The Windows VFS write path is a file.");

            Directory.CreateDirectory(WriteHostPath);
            DropStoreProbes();
        }

        private string GetReadableFilePath()
        {
            string HostPath = EffectiveReadHostPath;

            if (string.IsNullOrWhiteSpace(HostPath) || !File.Exists(HostPath))
                throw new FileNotFoundException(GuestPath);

            return HostPath;
        }

        // Before the host name goes or names another file. A file of the read layer is copied up first when an open can change it.
        internal bool KeepWithoutName(bool Writes)
        {
            lock (HandleLock)
            {
                if (Nameless)
                    return true;

                Nameless = HoldsWriteHandle;
                if (Nameless)
                    return true;

                CloseCachedHandle();
                try
                {
                    if (Writes)
                        EnsureWriteStore(true);

                    CachedHandle = OpenToKeep();
                    CachedHandlePath = WriteHostPath;
                    CachedHandleReadable = true;
                    return true;
                }
                catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
                {
                    Utils.LogError($"[WindowsFileStream] {GuestPath} loses its name and cannot be kept open: {Error.Message}");
                    return false;
                }
                finally
                {
                    Nameless = true;
                }
            }
        }

        private SafeFileHandle OpenToKeep()
        {
            if (!File.Exists(WriteHostPath))
            {
                CachedHandleWritable = false;
                return File.OpenHandle(ReadHostPath, FileMode.Open, FileAccess.Read, ShareMode);
            }

            try
            {
                CachedHandleWritable = true;
                return File.OpenHandle(WriteHostPath, FileMode.Open, FileAccess.ReadWrite, ShareMode);
            }
            catch (UnauthorizedAccessException)
            {
                CachedHandleWritable = false;
                return File.OpenHandle(WriteHostPath, FileMode.Open, FileAccess.Read, ShareMode);
            }
        }

        // A copy in the write store takes the place of a file in the read layer, so a handle there is asked for again.
        private SafeFileHandle AcquireReadHandle()
        {
            if (Nameless || HoldsWriteStoreFile)
                return CachedHandle;

            string HostPath = EffectiveReadHostPath;
            if (string.IsNullOrWhiteSpace(HostPath))
            {
                CloseCachedHandle();
                return null;
            }

            if (CachedHandle != null && CachedHandleReadable && string.Equals(CachedHandlePath, HostPath, StringComparison.Ordinal))
                return CachedHandle;

            CloseCachedHandle();
            if (!ExistsAsFile)
                return null;

            try
            {
                CachedHandle = File.OpenHandle(HostPath, FileMode.Open, FileAccess.Read, ShareMode);
            }
            catch (Exception Ex) when (Ex is FileNotFoundException || Ex is DirectoryNotFoundException)
            {
                // The probe is memoized, and another host process can remove the file after it.
                return null;
            }

            CachedHandlePath = HostPath;
            CachedHandleWritable = false;
            CachedHandleReadable = true;
            return CachedHandle;
        }

        // WriteHostPath looks for links in the whole path, which a read of a system file never needs.
        private bool HoldsWriteStoreEntry =>
            CachedHandle != null && !CachedHandleInReadLayer && string.Equals(CachedHandlePath, WriteHostPath, StringComparison.Ordinal);

        private bool HoldsWriteStoreFile => CachedHandleReadable && HoldsWriteStoreEntry;

        private bool HoldsWriteHandle => CachedHandleWritable && HoldsWriteStoreEntry;

        private SafeFileHandle AcquireWriteHandle()
        {
            DropReadLease();
            if (HoldsWriteHandle)
                return CachedHandle;

            // Such a handle can be one of the read layer, which is never written.
            if (Nameless)
                throw new UnauthorizedAccessException("The file has no name to open it by.");

            SafeFileHandle Opened;
            if (HoldsWriteStoreEntry)
            {
                Opened = Reopen(CachedHandle, FileAccess.ReadWrite);
            }
            else
            {
                EnsureWriteStore(true);
                Opened = File.OpenHandle(WriteHostPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, ShareMode);
            }

            CloseCachedHandle();
            CachedHandle = Opened;
            CachedHandlePath = WriteHostPath;
            CachedHandleWritable = true;
            CachedHandleReadable = true;
            return CachedHandle;
        }

        // A handle of its own for a mapping, which outlives this stream. Only a file of the write store has one.
        internal SafeFileHandle OpenWriteStoreFile()
        {
            HostFileChanging?.Invoke(GuestPath);
            lock (HandleLock)
                return Reopen(AcquireWriteHandle(), FileAccess.ReadWrite);
        }

        // As OpenWriteStoreFile, to read. Null while this stream reads from the read layer.
        internal SafeFileHandle TryOpenStoreFileToRead()
        {
            lock (HandleLock)
            {
                SafeFileHandle Held = AcquireReadHandle();
                return Held != null && HoldsWriteStoreFile ? Reopen(Held, FileAccess.Read) : null;
            }
        }

        // NT works on the file that was opened, whatever has its name by now.
        private static SafeFileHandle Reopen(SafeFileHandle Held, FileAccess Access)
        {
            if (!GeneralHelper.IsWindows)
                return File.OpenHandle("/proc/self/fd/" + Held.DangerousGetHandle(), FileMode.Open, Access, ShareMode);

            uint Rights = Access == FileAccess.Read ? NativeWinImports.GenericRead : NativeWinImports.GenericRead | NativeWinImports.GenericWrite;
            SafeFileHandle Reopened = NativeWinImports.ReOpenFile(Held, Rights, ShareMode, 0);
            if (!Reopened.IsInvalid)
                return Reopened;

            int Error = Marshal.GetLastPInvokeError();
            Reopened.Dispose();
            string Message = new Win32Exception(Error).Message;
            throw Error == NativeWinImports.ErrorAccessDenied ? new UnauthorizedAccessException(Message) : new IOException(Message, unchecked((int)0x80070000) | Error);
        }

        // A host that keeps no handle from the lookup would find the file by its name again at the first write.
        internal void HoldFile()
        {
            lock (HandleLock)
            {
                if (CachedHandle != null)
                    return;

                try
                {
                    AcquireReadHandle();
                }
                catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
                {
                    Utils.LogError($"[WindowsFileStream] {GuestPath} is not held open, so its first write goes by name: {Error.Message}");
                }
            }
        }

        /// <summary>
        /// Settles both store probes with one host open, as NT does with the open itself, and keeps the handle for
        /// the queries and reads that follow. Hosts that cannot answer this way leave the probes to run by path.
        /// </summary>
        public void OpenForLookup(bool ReadData)
        {
            lock (HandleLock)
            {
                int Version = Volatile.Read(ref VfsProbeVersion);
                WriteLookupKind = GeneralHelper.IO.HostEntryKind.Unknown;
                ReadLookupKind = GeneralHelper.IO.HostEntryKind.Unknown;
                LookupVersion = Version;

                if (!TryOpenStore(Paths.UncheckedWrite, ReadData, out GeneralHelper.IO.HostEntryKind Kind, out bool IsFile, out bool IsDirectory, out FileAttributes Attributes))
                    return;

                // The answer counts only when no link is on the way. With one, the store is asked again where the links lead.
                if (Kind != GeneralHelper.IO.HostEntryKind.MissingPath && !Paths.IsDirect(Kind, Attributes))
                {
                    CloseCachedHandle();
                    if (!TryOpenStore(WriteHostPath, ReadData, out Kind, out IsFile, out IsDirectory, out Attributes))
                        return;
                }

                WriteLookupKind = Kind;
                SettleWriteProbe(IsFile, IsDirectory, Attributes, Version);
                if (IsFile || IsDirectory)
                    return;

                if (!ReadsWriteStore
                    && !TryOpenStore(ReadHostPath, ReadData, out Kind, out IsFile, out IsDirectory, out Attributes, InReadLayer: true))
                    return;

                ReadLookupKind = Kind;
                ReadProbeIsFile = IsFile;
                ReadProbeIsDirectory = IsDirectory;
                ReadProbeAttributes = Attributes;
                ReadProbeVersion = Version;
            }
        }

        /// <summary>
        /// Whether the guest path's parent directory exists, as the lookup open found it in either store. Null
        /// when that open could not tell.
        /// </summary>
        public bool? KnownParentExists
        {
            get
            {
                if (LookupVersion != Volatile.Read(ref VfsProbeVersion))
                    return null;

                if (WriteLookupKind == GeneralHelper.IO.HostEntryKind.Missing)
                    return true;

                if (WriteLookupKind != GeneralHelper.IO.HostEntryKind.MissingPath)
                    return null;

                return ReadLookupKind switch
                {
                    GeneralHelper.IO.HostEntryKind.Missing => true,
                    GeneralHelper.IO.HostEntryKind.MissingPath => false,
                    _ => null
                };
            }
        }

        private bool WriteParentKnownToExist =>
            LookupVersion == Volatile.Read(ref VfsProbeVersion)
            && (WriteLookupKind == GeneralHelper.IO.HostEntryKind.Missing || WriteLookupKind == GeneralHelper.IO.HostEntryKind.File);

        /// <summary>
        /// Returns the memoized probe of the VFS write copy while nothing has reshaped the sandbox since.
        /// </summary>
        public bool TryGetCurrentWriteProbe(out bool IsFile, out bool IsDirectory, out FileAttributes Attributes)
        {
            IsFile = WriteProbeIsFile;
            IsDirectory = WriteProbeIsDirectory;
            Attributes = WriteProbeAttributes;
            return WriteProbeVersion == Volatile.Read(ref VfsProbeVersion);
        }

        internal static bool TryGetStoreAttributes(WindowsFileStream? Stream, string HostPath, out FileAttributes Attributes)
        {
            Attributes = 0;
            if (string.IsNullOrEmpty(HostPath))
                return false;

            if (Stream != null && string.Equals(Stream.WriteHostPath, HostPath, StringComparison.Ordinal)
                && Stream.TryGetCurrentWriteProbe(out bool IsFile, out bool IsDirectory, out Attributes))
                return IsFile || IsDirectory;

            return GeneralHelper.IO.TryGetHostAttributes(new FileInfo(HostPath), out Attributes);
        }

        private bool TryOpenStore(string HostPath, bool ReadData, out GeneralHelper.IO.HostEntryKind Kind, out bool IsFile, out bool IsDirectory, out FileAttributes Attributes,
            bool InReadLayer = false)
        {
            IsFile = false;
            IsDirectory = false;
            Attributes = 0;
            Kind = GeneralHelper.IO.HostEntryKind.Unknown;
            if (string.IsNullOrWhiteSpace(HostPath))
                return true;

            Kind = GeneralHelper.IO.TryOpenHostEntry(HostPath, ReadData, out SafeFileHandle Handle, out Attributes);
            if (Kind == GeneralHelper.IO.HostEntryKind.Unknown)
                return false;

            IsFile = Kind == GeneralHelper.IO.HostEntryKind.File;
            IsDirectory = Kind == GeneralHelper.IO.HostEntryKind.Directory;
            if (Handle != null)
            {
                CloseCachedHandle();
                CachedHandle = Handle;
                CachedHandlePath = HostPath;
                CachedHandleWritable = false;
                CachedHandleReadable = ReadData && IsFile;
                CachedHandleInReadLayer = InReadLayer;
            }

            return true;
        }

        private void CloseCachedHandle(bool Later = false)
        {
            DropReadLease();
            if (Later)
                GeneralHelper.IO.CloseHandleLater(CachedHandle);
            else
                CachedHandle?.Dispose();

            ReadEvent?.Dispose();
            ReadEvent = null;
            CachedHandle = null;
            CachedHandlePath = null;
            CachedHandleWritable = false;
            CachedHandleReadable = false;
            CachedHandleInReadLayer = false;
        }

        protected override void Dispose(bool disposing)
        {
            lock (HandleLock)
            {
                CloseCachedHandle(true);
            }

            base.Dispose(disposing);
        }

        // Copies the file into the write store, so a writer that opens the host file itself writes the copy.
        public void MaterializeWriteStore()
        {
            if (!Nameless)
                EnsureWriteStore(true);
        }

        private void EnsureWriteStore(bool CopyExisting)
        {
            if (string.IsNullOrWhiteSpace(WriteHostPath))
                throw new UnauthorizedAccessException("No Windows VFS write path is available.");

            if (File.Exists(WriteHostPath))
            {
                // Another process made it since the probe.
                if (WriteProbeFoundNothing)
                    DropStoreProbes();
                return;
            }

            if (Directory.Exists(WriteHostPath))
                throw new UnauthorizedAccessException("The Windows VFS write path is a directory.");

            EnsureWriteParentExists();
            HostFileChanging?.Invoke(GuestPath);

            if (CopyExisting && !IsSamePath(ReadHostPath, WriteHostPath) && !string.IsNullOrWhiteSpace(ReadHostPath) && File.Exists(ReadHostPath))
            {
                try
                {
                    GeneralHelper.IO.PlaceHostFile(WriteHostPath, false, Staged => GeneralHelper.IO.CopyHostContents(ReadHostPath, Staged));
                }
                catch (IOException) when (File.Exists(WriteHostPath))
                {
                    // Another process made the copy first.
                }

                DropStoreProbes();
                return;
            }

            using FileStream Stream = new FileStream(WriteHostPath, FileMode.OpenOrCreate, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
            DropStoreProbes();
        }

        private void EnsureWriteParentExists() => EnsureParentExists(WriteHostPath);

        private static void EnsureParentExists(string HostPath)
        {
            string Parent = Path.GetDirectoryName(HostPath);
            if (string.IsNullOrEmpty(Parent))
                throw new DirectoryNotFoundException(HostPath);

            Directory.CreateDirectory(Parent);
        }

        private static void ValidateBuffer(byte[] buffer, int offset, int count)
        {
            if (buffer == null)
                throw new ArgumentNullException(nameof(buffer));

            if (offset < 0 || count < 0 || offset > buffer.Length - count)
                throw new ArgumentOutOfRangeException();
        }

        internal static bool IsSamePath(string A, string B)
        {
            if (string.IsNullOrWhiteSpace(A) || string.IsNullOrWhiteSpace(B))
                return false;

            try
            {
                string FullA = Path.GetFullPath(A);
                string FullB = Path.GetFullPath(B);
                return string.Equals(FullA, FullB, GeneralHelper.IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
            }
            catch
            {
                return string.Equals(A, B, GeneralHelper.IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
            }
        }
    }
}
