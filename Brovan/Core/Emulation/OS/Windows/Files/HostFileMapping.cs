using System;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Threading;
using Brovan.Core.Helpers;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class HostFileMapping : IDisposable
    {
        private readonly MemoryMappedFile Map;
        private readonly WinImageLayoutCache.View Whole;
        private readonly IDisposable? Claim;
        private long GrownFrom = -1;
        private int Ended;

        // Null on Windows once the section keeps the mapping, because an open file would keep its folder from being renamed.
        internal SafeFileHandle? File { get; private set; }

        internal GeneralHelper.IO.HostFileStamp Identity { get; }

        // Windows uses a mapping name and Linux a /proc descriptor path. Empty on Android, where the child goes by the guest path.
        internal string Location { get; }

        internal IntPtr Pointer => Whole.Pointer;

        internal bool IsDisposed => Volatile.Read(ref Ended) != 0;

        internal bool Writable { get; }

        // Brovan itself can write to a page that the guest only reads, so the host pages take writes also then, and keep them from the file.
        private static MemoryMappedFileAccess AccessFor(bool Writable) => Writable ? MemoryMappedFileAccess.ReadWrite : MemoryMappedFileAccess.CopyOnWrite;

        // Owns Map, also when it throws. File and Claim stay with the caller then.
        private HostFileMapping(SafeFileHandle? File, MemoryMappedFile Map, IDisposable? Claim, string Location, ulong Size, bool Writable, in GeneralHelper.IO.HostFileStamp Identity)
        {
            this.Map = Map;
            this.Claim = Claim;
            this.Location = Location;
            this.Writable = Writable;
            this.Identity = Identity;
            Whole = WinImageLayoutCache.View.Create(Map, (long)Size, AccessFor(Writable));
            this.File = File;
        }

        // Before this, Dispose gives the file its old length back.
        internal void Keep()
        {
            GrownFrom = -1;
            if (!GeneralHelper.IsWindows)
                return;

            File?.Dispose();
            File = null;
        }

        internal static NTSTATUS TryCreate(WindowsFileStream Stream, ulong Size, out HostFileMapping? Mapping)
        {
            Mapping = null;
            SafeFileHandle? File = null;
            IDisposable? Claim = null;
            try
            {
                File = Stream.OpenWriteStoreFile();
                GeneralHelper.IO.HostFileStamp Identity = IdentityOf(File);
                Claim = WinImageLayoutCache.BeginWriting(Identity);
                GeneralHelper.IO.HoldFileLength(File);
                long Length = RandomAccess.GetLength(File);
                GeneralHelper.IO.ReserveFileSpace(File, 0, (long)Size);
                Mapping = Create(File, Claim, Size, true, Identity);
                if ((ulong)Length < Size)
                    Mapping.GrownFrom = Length;
                return NTSTATUS.STATUS_SUCCESS;
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException || Error is ArgumentException)
            {
                Utils.LogError($"[HostFileMapping] \"{Stream.GuestPath}\" gets no writable section of 0x{Size:X} bytes: {Error.Message}");
                File?.Dispose();
                Claim?.Dispose();
                return WinSysHelper.StatusOfHostFile(Error, NTSTATUS.STATUS_ACCESS_DENIED);
            }
        }

        // Null when the write store does not have the file or the host refuses.
        internal static HostFileMapping? TryCreateReadOnly(WindowsFileStream Stream, ulong Size)
        {
            SafeFileHandle? File = null;
            try
            {
                File = Stream.TryOpenStoreFileToRead();
                if (File == null)
                    return null;

                GeneralHelper.IO.HoldFileLength(File);
                if ((ulong)RandomAccess.GetLength(File) >= Size)
                    return Create(File, null, Size, false, IdentityOf(File));
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException || Error is ArgumentException)
            {
                Utils.LogError($"[HostFileMapping] \"{Stream.GuestPath}\" gets no section of its own pages: {Error.Message}");
            }

            File?.Dispose();
            return null;
        }

        private static HostFileMapping Create(SafeFileHandle File, IDisposable? Claim, ulong Size, bool Writable, in GeneralHelper.IO.HostFileStamp Identity)
        {
            string? Name = GeneralHelper.IsWindows ? GuestSharedMemory.NewMappingName() : null;
            string Location = Name ?? (Android.AndroidHost.IsActive ? string.Empty : GuestSharedMemory.ProcDescriptorPath((int)File.DangerousGetHandle()));
            return new HostFileMapping(File, CreateMap(File, Name, Size, Writable), Claim, Location, Size, Writable, Identity);
        }

        // NT: a section makes its file longer under the lock of the file, never shorter.
        private static MemoryMappedFile CreateMap(SafeFileHandle File, string? Name, ulong Size, bool Writable)
        {
            while (true)
            {
                bool Grows = GeneralHelper.IsWindows && Writable && (ulong)RandomAccess.GetLength(File) < Size;
                try
                {
                    return MemoryMappedFile.CreateFromFile(File, Name, Grows ? (long)Size : 0, AccessFor(Writable), HandleInheritability.None, true);
                }
                catch (ArgumentOutOfRangeException) when (Grows)
                {
                    // Another writer made the file longer than the section in between, so nothing is left to grow.
                }
            }
        }

        // For the child of an inherited section. The file must be the one of the parent, whatever has its name by now.
        internal static HostFileMapping? TryOpen(string Location, string? GuestPath, ulong Size, bool Writable, in GeneralHelper.IO.HostFileStamp Identity)
        {
            SafeFileHandle? File = null;
            IDisposable? Claim = null;
            try
            {
                MemoryMappedFile? Map;
                if (GeneralHelper.IsWindows)
                {
                    Map = GuestSharedMemory.OpenNamedMappingHandle(Location);
                    if (Map == null)
                        return null;
                }
                else
                {
                    File = OpenFileOfParent(Location, GuestPath, Writable);
                    if (File == null || !Identity.IsKnown || !IdentityOf(File).IsSameFile(Identity))
                    {
                        Utils.LogError($"[HostFileMapping] \"{GuestPath}\" is not the file of the inherited section any more.");
                        File?.Dispose();
                        return null;
                    }

                    GeneralHelper.IO.HoldFileLength(File);
                    if ((ulong)RandomAccess.GetLength(File) < Size)
                        throw new IOException("The file is shorter than its section.");
                    if (Location.Length != 0)
                        Location = GuestSharedMemory.ProcDescriptorPath((int)File.DangerousGetHandle());
                    Map = MemoryMappedFile.CreateFromFile(File, null, 0, AccessFor(Writable), HandleInheritability.None, true);
                }

                Claim = Writable ? WinImageLayoutCache.BeginWriting(Identity) : null;
                return new HostFileMapping(File, Map, Claim, Location, Size, Writable, Identity);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException || Error is ArgumentException)
            {
                Utils.LogError($"[HostFileMapping] The inherited section of \"{GuestPath}\" cannot be mapped: {Error.Message}");
                File?.Dispose();
                Claim?.Dispose();
                return null;
            }
        }

        private static SafeFileHandle? OpenFileOfParent(string Location, string? GuestPath, bool Writable)
        {
            if (Location.Length != 0)
                return GuestSharedMemory.OpenDescriptor(Location, Writable ? FileAccess.ReadWrite : FileAccess.Read);

            using WindowsFileStream? Stream = string.IsNullOrEmpty(GuestPath) ? null : WindowsFileStream.FromGuestPath(GuestPath);
            if (Stream is not { ExistsAsFile: true })
                return null;
            return Writable ? Stream.OpenWriteStoreFile() : Stream.TryOpenStoreFileToRead();
        }

        private static GeneralHelper.IO.HostFileStamp IdentityOf(SafeFileHandle File)
            => GeneralHelper.IO.TryGetHandleIdentity(File, out ulong Volume, out ulong IdLow, out ulong IdHigh)
                ? new GeneralHelper.IO.HostFileStamp(Volume, IdLow, IdHigh, 0, 0, 0)
                : default;

        private static void ShrinkBack(SafeFileHandle File, long Length)
        {
            try
            {
                GeneralHelper.IO.SetFileLength(File, Length);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[HostFileMapping] A file keeps the length that its section asked for: {Error.Message}");
            }
        }

        // The host keeps each page shared until its first write through this view, as NT does. Null when the host refuses.
        internal WinImageLayoutCache.View? TryCreatePrivateView(ulong Offset, ulong Size)
        {
            try
            {
                return WinImageLayoutCache.View.Create(Map, (long)Size, MemoryMappedFileAccess.CopyOnWrite, (long)Offset, OwnsMapping: false);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException || Error is ArgumentException)
            {
                Utils.LogError($"[HostFileMapping] No private view of 0x{Size:X} bytes: {Error.Message}");
                return null;
            }
        }

        // The view stays until the flush ended, also when the section goes first.
        internal Action TakeFlush(ulong Offset, ulong Size) => Whole.TakeFlush((long)Offset, (long)Size);

        public void Dispose()
        {
            if (IsDisposed)
                return;

            Whole.Dispose();
            if (GrownFrom >= 0)
                ShrinkBack(File!, GrownFrom);
            File?.Dispose();
            Claim?.Dispose();
            Volatile.Write(ref Ended, 1);
        }
    }
}
