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
        private int Ended;

        // Null on Windows, where an open file would keep its folder from being renamed.
        internal SafeFileHandle? File { get; }

        internal GeneralHelper.IO.HostFileStamp Identity { get; }

        // Windows uses a mapping name and Linux a /proc descriptor path. Empty on Android, where the child goes by the guest path.
        internal string Location { get; }

        internal IntPtr Pointer => Whole.Pointer;

        internal bool IsDisposed => Volatile.Read(ref Ended) != 0;

        // Owns Map, also when it throws. File and Claim stay with the caller then.
        private HostFileMapping(SafeFileHandle? File, MemoryMappedFile Map, IDisposable? Claim, string Location, ulong Size, in GeneralHelper.IO.HostFileStamp Identity)
        {
            this.Map = Map;
            this.Claim = Claim;
            this.Location = Location;
            this.Identity = Identity;
            Whole = WinImageLayoutCache.View.Create(Map, (long)Size, MemoryMappedFileAccess.ReadWrite);
            if (GeneralHelper.IsWindows)
                File?.Dispose();
            else
                this.File = File;
        }

        internal static NTSTATUS TryCreate(WindowsFileStream Stream, ulong Size, out HostFileMapping? Mapping)
        {
            Mapping = null;
            SafeFileHandle? File = null;
            IDisposable? Claim = null;
            long GrownFrom = -1;
            try
            {
                File = Stream.OpenWriteStoreFile();
                GeneralHelper.IO.HostFileStamp Identity = IdentityOf(File);
                Claim = WinImageLayoutCache.BeginWriting(Identity);
                GeneralHelper.IO.HoldFileLength(File);
                long Length = RandomAccess.GetLength(File);
                if ((ulong)Length < Size)
                    GrownFrom = Length;
                GeneralHelper.IO.ReserveFileSpace(File, Length, (long)Size);

                string? Name = GeneralHelper.IsWindows ? GuestSharedMemory.NewMappingName() : null;
                string Location = Name ?? (Android.AndroidHost.IsActive ? string.Empty : GuestSharedMemory.ProcDescriptorPath((int)File.DangerousGetHandle()));
                MemoryMappedFile Map = MemoryMappedFile.CreateFromFile(File, Name, 0, MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, true);
                Mapping = new HostFileMapping(File, Map, Claim, Location, Size, Identity);
                return NTSTATUS.STATUS_SUCCESS;
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException || Error is ArgumentException)
            {
                Utils.LogError($"[HostFileMapping] \"{Stream.GuestPath}\" gets no writable section of 0x{Size:X} bytes: {Error.Message}");
                if (GrownFrom >= 0)
                    ShrinkBack(File!, GrownFrom);
                File?.Dispose();
                Claim?.Dispose();
                return WinSysHelper.StatusOfHostFile(Error, NTSTATUS.STATUS_ACCESS_DENIED);
            }
        }

        // For the child of an inherited section. The file must be the one of the parent, whatever has its name by now.
        internal static HostFileMapping? TryOpen(string Location, string? GuestPath, ulong Size, in GeneralHelper.IO.HostFileStamp Identity)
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
                    File = OpenFileOfParent(Location, GuestPath);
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
                    Map = MemoryMappedFile.CreateFromFile(File, null, 0, MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, true);
                }

                Claim = WinImageLayoutCache.BeginWriting(Identity);
                return new HostFileMapping(File, Map, Claim, Location, Size, Identity);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException || Error is ArgumentException)
            {
                Utils.LogError($"[HostFileMapping] The inherited section of \"{GuestPath}\" cannot be mapped: {Error.Message}");
                File?.Dispose();
                Claim?.Dispose();
                return null;
            }
        }

        private static SafeFileHandle? OpenFileOfParent(string Location, string? GuestPath)
        {
            if (Location.Length != 0)
                return GuestSharedMemory.OpenDescriptor(Location);

            using WindowsFileStream? Stream = string.IsNullOrEmpty(GuestPath) ? null : WindowsFileStream.FromGuestPath(GuestPath);
            return Stream is { ExistsAsFile: true } ? Stream.OpenWriteStoreFile() : null;
        }

        private static GeneralHelper.IO.HostFileStamp IdentityOf(SafeFileHandle File)
            => GeneralHelper.IO.TryGetHandleIdentity(File, out ulong Volume, out ulong IdLow, out ulong IdHigh)
                ? new GeneralHelper.IO.HostFileStamp(Volume, IdLow, IdHigh, 0, 0, 0)
                : default;

        private static void ShrinkBack(SafeFileHandle File, long Length)
        {
            try
            {
                RandomAccess.SetLength(File, Length);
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
            File?.Dispose();
            Claim?.Dispose();
            Volatile.Write(ref Ended, 1);
        }
    }
}
