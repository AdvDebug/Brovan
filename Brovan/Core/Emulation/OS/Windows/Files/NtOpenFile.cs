using System;
using Brovan;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtOpenFile : IWinSyscall
    {
        private const uint FILE_DIRECTORY_FILE = 0x00000001;
        internal const uint FILE_NON_DIRECTORY_FILE = 0x00000040;
        private const uint FILE_OPEN = 1;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            using GeneralHelper.IO.ProbeScope Scope = GeneralHelper.IO.BeginProbeScope();
            ulong FileHandlePtr = Instance.WinHelper.GetArg(0);
            ulong DesiredAccess = (uint)NtCreateFile.MapGenericAccess((uint)Instance.WinHelper.GetArg(1));
            ulong ObjectAttributes = Instance.WinHelper.GetArg(2);
            ulong IoStatusBlockPtr = Instance.WinHelper.GetArg(3);

            uint ShareAccess = (uint)Instance.WinHelper.GetArg(4);
            uint OpenOptions = (uint)Instance.WinHelper.GetArg(5);

            if (FileHandlePtr == 0 || ObjectAttributes == 0 || IoStatusBlockPtr == 0)
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Instance.WinHelper.TryReadObjectAttributesName(ObjectAttributes, out ulong AttributesRoot, out uint Attributes, out string ObjectName, out string FullName, out NTSTATUS ObjectNameStatus))
                return ObjectNameStatus;

            bool Inherit = (Attributes & WinSysHelper.OBJ_INHERIT) != 0;

            ConsoleOpen Console = new ConsoleOpen(FileHandlePtr, IoStatusBlockPtr, (AccessMask)(uint)DesiredAccess, AttributesRoot, ShareAccess, OpenOptions, Inherit);
            if (ConsoleDriver.TryOpen(Instance, in Console, ObjectName, FullName, out NTSTATUS ConsoleStatus))
                return ConsoleStatus;

            if (NtCreateFile.TryOpenPipeRelative(Instance, FileHandlePtr, IoStatusBlockPtr, (AccessMask)(uint)DesiredAccess, AttributesRoot, ObjectName, OpenOptions, Inherit, out NTSTATUS PipeStatus))
                return PipeStatus;

            if (string.IsNullOrEmpty(ObjectName))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            string Normalized = NormalizeNtObjectPath(FullName);

            if (NtCreateFile.TryGetDosVolumeDevicePath(Instance, Normalized, out string VolumeDevicePath))
            {
                if (VolumeDevicePath == null)
                    return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

                if (NtCreateFile.TryOpenDevice(Instance, VolumeDevicePath, Array.Empty<byte>(), (uint)DesiredAccess, FileHandlePtr, IoStatusBlockPtr, CreateOptions: 0, Inherit,
                    out NTSTATUS VolumeStatus))
                    return VolumeStatus;

                return NtCreateFile.CreateDeviceHandle(Instance, FileHandlePtr, IoStatusBlockPtr, (AccessMask)(uint)DesiredAccess, VolumeDevicePath, null, Inherit: Inherit);
            }

            if (!NtCreateFile.IsRootRelativeName(FullName, AttributesRoot) &&
                NtCreateFile.TryOpenPipeDirectory(Instance, FileHandlePtr, IoStatusBlockPtr, (AccessMask)(uint)DesiredAccess, Normalized, FILE_OPEN, OpenOptions, Inherit, out NTSTATUS DirectoryStatus))
                return DirectoryStatus;

            if (!NtCreateFile.IsRootRelativeName(FullName, AttributesRoot) &&
                NtCreateFile.TryOpenDevice(Instance, Normalized, Array.Empty<byte>(), (uint)DesiredAccess, FileHandlePtr, IoStatusBlockPtr, OpenOptions, Inherit, out NTSTATUS DeviceStatus))
                return DeviceStatus;

            string Path = ResolveNtPath(Instance, FullName, AttributesRoot);
            if (string.IsNullOrEmpty(Path))
                return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

            if (Instance.WinHelper.IsMissingDrive(Path))
                return NTSTATUS.STATUS_OBJECT_PATH_NOT_FOUND;

            NTSTATUS Status = OpenPath(Instance, Path, (AccessMask)(uint)DesiredAccess, ShareAccess, OpenOptions, Inherit, out ulong Handle);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Instance.WinHelper.WritePointer(FileHandlePtr, Handle);
            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlockPtr, NTSTATUS.STATUS_SUCCESS, 1);

            return NTSTATUS.STATUS_SUCCESS;
        }

        // Path is a resolved guest path.
        internal static NTSTATUS OpenPath(BinaryEmulator Instance, string Path, AccessMask DesiredAccess, uint ShareAccess, uint OpenOptions, bool Inherit, out ulong Handle)
        {
            Handle = 0;

            NTSTATUS Status = PrepareExisting(Instance, ref Path, ref DesiredAccess, ShareAccess, OpenOptions, out WindowsFileStream Stream, out bool IsDirectory);
            if (Status != NTSTATUS.STATUS_SUCCESS)
            {
                Stream?.Dispose();
                return Status;
            }

            bool DeleteOnClose = (OpenOptions & NtCreateFile.FILE_DELETE_ON_CLOSE) != 0;
            WinFile FileObj = new WinFile
            {
                Path = Path,
                Device = false,
                Real = true,
                Directory = IsDirectory,
                Handler = null,
                FileStream = Stream,
                DeleteOnClose = DeleteOnClose,
                GrantedAccess = DesiredAccess,
                ShareAccess = ShareAccess,
                Mode = NtCreateFile.ModeFromCreateOptions(OpenOptions)
            };

            Handle = Instance.WinHelper.InsertFileHandle(FileObj, DesiredAccess, Inherit).Handle;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // The stream comes back on failure too, for a caller that creates the file.
        internal static NTSTATUS PrepareExisting(BinaryEmulator Instance, ref string Path, ref AccessMask DesiredAccess, uint ShareAccess, uint OpenOptions, out WindowsFileStream Stream, out bool IsDirectory)
        {
            Stream = null;
            IsDirectory = (OpenOptions & FILE_DIRECTORY_FILE) != 0 || Path.EndsWith("\\", StringComparison.Ordinal);

            if ((OpenOptions & FILE_NON_DIRECTORY_FILE) != 0 && IsDirectory)
                return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

            Path = Path.Replace('/', '\\').TrimEnd('\0');

            Stream = NtCreateFile.OpenLookupStream(Instance, Path, WinFile.AllowsRead(DesiredAccess), out bool ParentExists);
            return CheckExistingPath(Instance, Stream, Path, ref DesiredAccess, ShareAccess, OpenOptions, ParentExists, ref IsDirectory);
        }

        private static NTSTATUS CheckExistingPath(BinaryEmulator Instance, WindowsFileStream Stream, string Path, ref AccessMask DesiredAccess, uint ShareAccess, uint OpenOptions, bool ParentExists, ref bool IsDirectory)
        {
            NTSTATUS Status = NtCreateFile.ClassifyExisting(Stream, Path, OpenOptions, ref IsDirectory, out bool Exists);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (!Exists)
                return ParentExists ? NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND : NTSTATUS.STATUS_OBJECT_PATH_NOT_FOUND;

            if (Instance.WinHelper.IsNameDeletePending(Path))
                return NTSTATUS.STATUS_DELETE_PENDING;

            if ((OpenOptions & NtCreateFile.FILE_DELETE_ON_CLOSE) != 0)
            {
                if (!NtCreateFile.HasDeleteAccess(DesiredAccess))
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                if (Stream.IsReadOnly)
                    return NTSTATUS.STATUS_CANNOT_DELETE;
            }

            DesiredAccess = NtCreateFile.ResolveMaximumAccess(DesiredAccess, Stream, IsDirectory);
            if (!IsDirectory && NtCreateFile.RefusesWriteAccess(Stream, DesiredAccess, FILE_OPEN))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            if (!Instance.WinHelper.ShareAccessAllows(Path, DesiredAccess, ShareAccess))
                return NTSTATUS.STATUS_SHARING_VIOLATION;

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static string NormalizeNtObjectPath(string Path)
        {
            if (string.IsNullOrEmpty(Path))
                return string.Empty;

            string Normalized = Path.Trim().TrimEnd('\0');

            if (Normalized.StartsWith("\\??\\", StringComparison.OrdinalIgnoreCase))
                Normalized = Normalized.Substring(4);

            return Normalized.Replace('/', '\\');
        }

        private static string ResolveNtPath(BinaryEmulator Instance, string NtPath, ulong RootDirectoryHandle)
        {
            string Path = Instance.WinHelper.ResolveWindowsFilePath(NtPath, RootDirectoryHandle);
            if (string.IsNullOrEmpty(Path))
                return null;

            return Path;
        }
    }
}
