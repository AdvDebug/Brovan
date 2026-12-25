using System;
using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtSetInformationFile : IWinSyscall
    {
        private const uint FileBasicInformationSize = 0x28;
        private const uint FilePositionInformationSize = 0x08;
        private const uint FilePipeInformationSize = 0x08;
        private const uint FileIoCompletionNotificationInformationSize = 0x04;
        private const uint FileModeInformationSize = 0x04;
        private const uint FileAllocationInformationSize = 0x08;
        private const uint FileEndOfFileInformationSize = 0x08;
        private const uint FileDispositionInformationSize = 0x01;
        private const uint FileDispositionInformationExSize = 0x04;
        private static uint GetFileRenameInformationHeaderSize(BinaryEmulator Instance) => Instance.WinHelper.PointerSize == 8 ? 0x14u : 0x0Cu;

        private const uint FILE_DISPOSITION_DELETE = 0x00000001;
        private const uint FILE_DISPOSITION_POSIX_SEMANTICS = 0x00000002;
        private const uint FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE = 0x00000010;

        private const uint FILE_RENAME_REPLACE_IF_EXISTS = 0x00000001;
        private const uint FILE_RENAME_POSIX_SEMANTICS = 0x00000002;
        private const uint FILE_RENAME_IGNORE_READONLY_ATTRIBUTE = 0x00000040;

        // A copy of IopSetOperationLength in ntoskrnl, indexed by information class.
        private static ReadOnlySpan<byte> SetOperationLength =>
        [
            0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00, 0x01, 0x08, 0x00,
            0x04, 0x00, 0x00, 0x08, 0x08, 0x00, 0x00, 0x08, 0x00, 0x10, 0x00, 0x08, 0x00, 0x48, 0x10, 0x18,
            0x38, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x08, 0x08, 0x04, 0x10, 0x04, 0x14, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
            0x04, 0x18, 0x00, 0x08, 0x00, 0x10, 0x00, 0x04, 0x18, 0x00, 0x04, 0x04, 0x04, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];

        // The checks and their order follow NtSetInformationFile in ntoskrnl, ahead of its handle reference.
        private static NTSTATUS ValidateParameters(BinaryEmulator Instance, ulong IoStatusBlock, ulong FileInformation, uint Length, uint FileInformationClass)
        {
            if (FileInformationClass >= (uint)SetOperationLength.Length || SetOperationLength[(int)FileInformationClass] == 0)
                return NTSTATUS.STATUS_INVALID_INFO_CLASS;

            if ((!Instance.IsX86Guest || Wow64KeepsLength(FileInformationClass)) && Length < SetOperationLength[(int)FileInformationClass])
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            if (!Instance.WinHelper.TryProbeIoStatusBlock(IoStatusBlock, out NTSTATUS ProbeStatus))
                return ProbeStatus;

            // A WOW64 buffer reaches the service realigned by the thunk.
            if (!Instance.IsX86Guest && Length != 0)
            {
                ulong Alignment = NtQueryInformationFile.QuerySetAlignmentRequirement[(int)FileInformationClass];
                if ((FileInformation & (Alignment - 1)) != 0)
                    return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // whNtSetInformationFile in wow64.dll copies a misaligned buffer, then reads a position itself.
        private static NTSTATUS CheckWow64Thunk(BinaryEmulator Instance, ulong FileInformation, uint Length, uint FileInformationClass)
        {
            if ((FileInformation & 7) != 0 && Length != 0 && !Instance.IsAccessible(FileInformation, Length, false))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (FileInformationClass == (uint)FILE_INFORMATION_CLASS.FilePositionInformation)
            {
                if (Length < FilePositionInformationSize)
                    return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

                return FileInformation == 0 || Instance.IsAccessible(FileInformation, FilePositionInformationSize, false)
                    ? NTSTATUS.STATUS_SUCCESS
                    : NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            return Wow64ForwardsClass(FileInformationClass) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_INFO_CLASS;
        }

        private static bool Wow64ForwardsClass(uint FileInformationClass) => FileInformationClass switch
        {
            4 or 10 or 11 or 13 or 14 or 16 or 19 or 20 or 23 or 25 or 27 or 29 or 30 or 31 or 32 or 36 or 39 or 40 or 41
                or 42 or 43 or 44 or 61 or 64 or 65 or 67 or 69 or 71 or 72 or 74 or 76 => true,
            _ => false,
        };

        // The service sees the caller's length only for these classes, because the thunk converts the others.
        private static bool Wow64KeepsLength(uint FileInformationClass) => FileInformationClass switch
        {
            4 or 13 or 14 or 16 or 23 or 40 or 41 or 43 or 44 or 64 or 67 or 71 or 74 or 76 => true,
            _ => false,
        };

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong FileHandle = Instance.WinHelper.GetArg(0);
            ulong IoStatusBlock = Instance.WinHelper.GetArg(1);
            ulong FileInformation = Instance.WinHelper.GetArg(2);
            uint Length = (uint)Instance.WinHelper.GetArg(3);
            uint FileInformationClass = (uint)Instance.WinHelper.GetArg(4);

            if (Instance.IsX86Guest)
            {
                NTSTATUS Thunk = CheckWow64Thunk(Instance, FileInformation, Length, FileInformationClass);
                if (Thunk != NTSTATUS.STATUS_SUCCESS)
                    return Thunk;
            }

            NTSTATUS Validation = ValidateParameters(Instance, IoStatusBlock, FileInformation, Length, FileInformationClass);
            if (Validation != NTSTATUS.STATUS_SUCCESS)
                return Validation;

            NTSTATUS Reference = Instance.WinHelper.ReferenceObjectByHandle(FileHandle, AccessMask.GiveTemp, out WinFile FileObj);
            if (Reference != NTSTATUS.STATUS_SUCCESS)
                return Reference;

            // NT reads the buffer in the class's own code, after the handle.
            if (!Instance.IsAccessible(FileInformation, Length, false))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            FILE_INFORMATION_CLASS InfoClass = (FILE_INFORMATION_CLASS)FileInformationClass;

            if (InfoClass == FILE_INFORMATION_CLASS.FileCompletionInformation)
                return HandleFileCompletionInformation(Instance, FileObj, IoStatusBlock, FileInformation, Length);

            if (InfoClass == FILE_INFORMATION_CLASS.FileIoCompletionNotificationInformation)
                return HandleIoCompletionNotification(Instance, FileObj, IoStatusBlock, FileInformation, Length);

            if (FileObj.IsNamedPipe && InfoClass == FILE_INFORMATION_CLASS.FilePipeInformation)
                return HandleFilePipeInformation(Instance, FileObj, IoStatusBlock, FileInformation, Length);

            if (FileObj.Device)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INVALID_DEVICE_REQUEST, 0);
                return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;
            }

            switch (InfoClass)
            {
                case FILE_INFORMATION_CLASS.FileBasicInformation:
                    return HandleFileBasicInformation(Instance, FileHandle, FileObj, IoStatusBlock, FileInformation, Length);
                case FILE_INFORMATION_CLASS.FileRenameInformation:
                case FILE_INFORMATION_CLASS.FileRenameInformationEx:
                    return HandleFileRenameInformation(Instance, FileHandle, FileObj, IoStatusBlock, FileInformation, Length, InfoClass == FILE_INFORMATION_CLASS.FileRenameInformationEx);
                case FILE_INFORMATION_CLASS.FileDispositionInformation:
                    return HandleFileDispositionInformation(Instance, FileHandle, FileObj, IoStatusBlock, FileInformation, Length);
                case FILE_INFORMATION_CLASS.FileDispositionInformationEx:
                    return HandleFileDispositionInformationEx(Instance, FileHandle, FileObj, IoStatusBlock, FileInformation, Length);
                case FILE_INFORMATION_CLASS.FilePositionInformation:
                    return HandleFilePositionInformation(Instance, FileHandle, FileObj, IoStatusBlock, FileInformation);
                case FILE_INFORMATION_CLASS.FileModeInformation:
                    return HandleFileModeInformation(Instance, FileObj, IoStatusBlock, FileInformation, Length);
                case FILE_INFORMATION_CLASS.FileAllocationInformation:
                    return HandleFileSizeInformation(Instance, FileHandle, FileObj, IoStatusBlock, FileInformation, Length, false);
                case FILE_INFORMATION_CLASS.FileEndOfFileInformation:
                    return HandleFileSizeInformation(Instance, FileHandle, FileObj, IoStatusBlock, FileInformation, Length, true);
                default:
                    if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                        Instance.TriggerEventMessage($"[!] NtSetInformationFile: FileInformationClass {InfoClass} (0x{FileInformationClass:X}) not implemented.", LogFlags.Syscall);
                    Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INVALID_INFO_CLASS, 0);
                    return NTSTATUS.STATUS_INVALID_INFO_CLASS;
            }
        }

        private static NTSTATUS HandleFilePipeInformation(BinaryEmulator Instance, WinFile FileObj, ulong IoStatusBlock, ulong FileInformation, uint Length)
        {
            if (Length < FilePipeInformationSize)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INFO_LENGTH_MISMATCH, 0);
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;
            }

            uint ReadMode = Instance._emulator.ReadMemoryUInt(FileInformation + 0x00);
            uint CompletionMode = Instance._emulator.ReadMemoryUInt(FileInformation + 0x04);

            uint PipeType = FileObj.Pipe?.PipeType ?? GuestNamedPipe.FILE_PIPE_BYTE_STREAM_MODE;

            // NT: a byte pipe cannot be read in message mode.
            if (ReadMode > GuestNamedPipe.FILE_PIPE_MESSAGE_MODE || CompletionMode > GuestNamedPipe.FILE_PIPE_COMPLETE_OPERATION ||
                (ReadMode == GuestNamedPipe.FILE_PIPE_MESSAGE_MODE && PipeType == GuestNamedPipe.FILE_PIPE_BYTE_STREAM_MODE))
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INVALID_PARAMETER, 0);
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            if (FileObj.Pipe == null)
            {
                // Host stream I/O always waits, so the stream cannot stop blocking.
                if (CompletionMode != GuestNamedPipe.FILE_PIPE_QUEUE_OPERATION)
                {
                    Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_NOT_SUPPORTED, 0);
                    return NTSTATUS.STATUS_NOT_SUPPORTED;
                }

                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_SUCCESS, 0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            FileObj.Pipe.ReadMode = ReadMode;
            FileObj.Pipe.CompletionMode = CompletionMode;

            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_SUCCESS, 0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: a file takes one binding and a synchronous file none, both refused before the port is looked up. Only a
        // binding writes the IO_STATUS_BLOCK.
        private static NTSTATUS HandleFileCompletionInformation(BinaryEmulator Instance, WinFile FileObj, ulong IoStatusBlock, ulong FileInformation, uint Length)
        {
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            if (Length < PointerSize * 2)
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            if (FileObj.CompletionHandle != 0 || FileObj.Synchronous)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ulong Port = Instance.WinHelper.ReadPointer(FileInformation);
            ulong Key = Instance.WinHelper.ReadPointer(FileInformation + PointerSize);

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(Port, AccessMask.None, out WinIoCompletion _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            FileObj.BindCompletionPort(Port, Key);

            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_SUCCESS, 0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: asynchronous handles only. Bits above the three FILE_SKIP_* flags are ignored.
        private static NTSTATUS HandleIoCompletionNotification(BinaryEmulator Instance, WinFile FileObj, ulong IoStatusBlock, ulong FileInformation, uint Length)
        {
            const uint KnownModes = 0x7;

            if (Length < FileIoCompletionNotificationInformationSize)
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            Span<byte> Modes = stackalloc byte[4];
            if (!Instance.ReadMemory(FileInformation, Modes))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (FileObj.Synchronous)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            FileObj.CompletionNotificationModes |= BinaryPrimitives.ReadUInt32LittleEndian(Modes) & KnownModes;

            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_SUCCESS, 0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS HandleFileBasicInformation(BinaryEmulator Instance, ulong FileHandle, WinFile FileObj, ulong IoStatusBlock, ulong FileInformation, uint Length)
        {
            if (Length < FileBasicInformationSize)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INFO_LENGTH_MISMATCH, 0);
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;
            }

            if (!HasWriteAttributesAccess(Instance, FileHandle))
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_ACCESS_DENIED, 0);
                return NTSTATUS.STATUS_ACCESS_DENIED;
            }

            long CreationTime = ReadInt64(Instance, FileInformation + 0x00);
            long LastAccessTime = ReadInt64(Instance, FileInformation + 0x08);
            long LastWriteTime = ReadInt64(Instance, FileInformation + 0x10);
            long ChangeTime = ReadInt64(Instance, FileInformation + 0x18);
            uint Attributes = ReadUInt32(Instance, FileInformation + 0x20);

            if (FileObj.Directory)
                Attributes |= (uint)FileAttributes.Directory;

            WindowsFileStream Stream = FileObj.GetFileStream(true);

            // A zero field leaves that attribute or timestamp alone.
            if (Attributes != 0)
                Stream?.TryApplyAttributes((FileAttributes)Attributes);

            Stream?.TryApplyTimes(CreationTime, LastAccessTime, LastWriteTime);

            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_SUCCESS, FileBasicInformationSize);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS HandleFileRenameInformation(BinaryEmulator Instance, ulong FileHandle, WinFile FileObj, ulong IoStatusBlock, ulong FileInformation, uint Length, bool Extended)
        {
            if (Length < GetFileRenameInformationHeaderSize(Instance))
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INFO_LENGTH_MISMATCH, 0);
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;
            }

            if (!HasDeleteAccess(Instance, FileHandle))
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_ACCESS_DENIED, 0);
                return NTSTATUS.STATUS_ACCESS_DENIED;
            }

            uint Flags = ReadUInt32(Instance, FileInformation + 0x00);
            if (!Extended)
                Flags = (Flags & 0xFF) != 0 ? FILE_RENAME_REPLACE_IF_EXISTS : 0;
            bool Is64 = Instance.WinHelper.PointerSize == 8;
            uint FileRenameInformationHeaderSize = GetFileRenameInformationHeaderSize(Instance);
            ulong RootDirectory = Instance.WinHelper.ReadPointer(FileInformation + (Is64 ? 0x08UL : 0x04UL));
            uint FileNameLength = ReadUInt32(Instance, FileInformation + (Is64 ? 0x10UL : 0x08UL));

            if (Length < FileRenameInformationHeaderSize + FileNameLength)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INFO_LENGTH_MISMATCH, 0);
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;
            }

            string SourcePath = FileObj.Path ?? string.Empty;
            string TargetName = ReadUnicodeString(Instance, FileInformation + FileRenameInformationHeaderSize, FileNameLength);
            if (string.IsNullOrEmpty(TargetName))
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INVALID_PARAMETER, 0);
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            string TargetPath = ResolveRenameTargetPath(Instance, SourcePath, RootDirectory, TargetName);
            if (string.IsNullOrEmpty(TargetPath))
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INVALID_PARAMETER, 0);
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            if (!IsSameVolume(SourcePath, TargetPath))
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_NOT_SAME_DEVICE, 0);
                return NTSTATUS.STATUS_NOT_SAME_DEVICE;
            }

            // NT gives a file that lost its name no other one.
            if (FileObj.Unlinked)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_ACCESS_DENIED, 0);
                return NTSTATUS.STATUS_ACCESS_DENIED;
            }

            // A rename onto the same name changes its case and collides with nothing.
            bool SameName = string.Equals(SourcePath, TargetPath, StringComparison.OrdinalIgnoreCase);
            WindowsFileStream TargetStream = WindowsFileStream.FromGuestPath(TargetPath);
            bool TargetDirectoryExists = !SameName && TargetStream.ExistsAsDirectory;
            bool TargetFileExists = !SameName && TargetStream.ExistsAsFile;

            if (TargetDirectoryExists || TargetFileExists)
            {
                NTSTATUS Refusal = CheckReplace(Instance, FileObj, TargetPath, TargetStream, TargetDirectoryExists, Flags);
                if (Refusal != NTSTATUS.STATUS_SUCCESS)
                {
                    Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, Refusal, 0);
                    return Refusal;
                }
            }

            WindowsFileStream SourceStream = FileObj.FileStream;
            Instance.WinHelper.ReleaseFileStreams(TargetPath, FileObj.Directory);
            Instance.WinHelper.ReleaseFileStreams(SourcePath, FileObj.Directory);

            bool Moved = (!TargetFileExists || Instance.WinHelper.HoldOpens(TargetPath))
                && (SameName ? ChangeNameCase(SourcePath, TargetPath, FileObj.Directory)
                    : MoveVirtualPath(SourcePath, TargetPath, FileObj.Directory, TargetFileExists, SourceStream, TargetStream));
            if (!Moved)
            {
                Instance.WinHelper.ReleaseFileStreams(TargetPath, FileObj.Directory);
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_ACCESS_DENIED, 0);
                return NTSTATUS.STATUS_ACCESS_DENIED;
            }

            if (TargetFileExists)
                Instance.WinHelper.UnlinkOpens(TargetPath, TargetPath);
            if (TargetDirectoryExists)
                Instance.WinHelper.EndWatchesOfRemoved(TargetPath);
            if (TargetDirectoryExists || TargetFileExists)
                Instance.WinHelper.UnlinkSectionPaths(TargetPath, FileObj.Directory);

            UpdateOpenFilePaths(Instance, SourcePath, TargetPath, FileObj.Directory);
            Instance.WinHelper.MoveSectionPaths(SourcePath, TargetPath, FileObj.Directory);

            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_SUCCESS, Length);
            if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                Instance.TriggerEventMessage($"[+] NtSetInformationFile: Renamed '{SourcePath}' -> '{TargetPath}'.", LogFlags.Syscall);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: a POSIX rename takes the name from a file that is open, and any other rename refuses that file.
        private static NTSTATUS CheckReplace(BinaryEmulator Instance, WinFile Source, string TargetPath, WindowsFileStream Target, bool TargetDirectory, uint Flags)
        {
            bool Posix = (Flags & FILE_RENAME_POSIX_SEMANTICS) != 0;
            if ((Flags & FILE_RENAME_REPLACE_IF_EXISTS) == 0)
                return NTSTATUS.STATUS_OBJECT_NAME_COLLISION;

            if (Posix && TargetDirectory != Source.Directory)
                return TargetDirectory ? NTSTATUS.STATUS_FILE_IS_A_DIRECTORY : NTSTATUS.STATUS_NOT_A_DIRECTORY;

            if (Instance.WinHelper.IsNameDeletePending(TargetPath))
                return NTSTATUS.STATUS_DELETE_PENDING;

            if (!Posix && (TargetDirectory || Instance.WinHelper.IsNameOpen(TargetPath)))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            if (TargetDirectory && !Target.IsDirectoryEmpty)
                return NTSTATUS.STATUS_DIRECTORY_NOT_EMPTY;

            const uint ShareAll = (uint)(FileShare.ReadWrite | FileShare.Delete);
            if (!TargetDirectory && !Instance.WinHelper.ShareAccessAllows(TargetPath, AccessMask.Delete, ShareAll))
                return NTSTATUS.STATUS_SHARING_VIOLATION;

            return Target.IsReadOnly && (Flags & FILE_RENAME_IGNORE_READONLY_ATTRIBUTE) == 0 ? NTSTATUS.STATUS_ACCESS_DENIED : NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS HandleFileDispositionInformation(BinaryEmulator Instance, ulong FileHandle, WinFile FileObj, ulong IoStatusBlock, ulong FileInformation, uint Length)
        {
            if (Length < FileDispositionInformationSize)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INFO_LENGTH_MISMATCH, 0);
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;
            }

            if (!HasDeleteAccess(Instance, FileHandle))
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_ACCESS_DENIED, 0);
                return NTSTATUS.STATUS_ACCESS_DENIED;
            }

            Span<byte> Data = Instance.WinHelper.ReadMemorySpan(FileInformation, 1);
            if (Data.Length == 0)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_ACCESS_VIOLATION, 0);
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            bool Delete = Data[0] != 0;
            if (Delete && FileObj.GetFileStream()?.IsReadOnly == true)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_CANNOT_DELETE, 0);
                return NTSTATUS.STATUS_CANNOT_DELETE;
            }

            if (Delete && !IsDeletableDirectory(FileObj))
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_DIRECTORY_NOT_EMPTY, 0);
                return NTSTATUS.STATUS_DIRECTORY_NOT_EMPTY;
            }

            Instance.WinHelper.SetFileDeletePending(FileObj, Delete);
            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_SUCCESS, FileDispositionInformationSize);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT rejects a non-empty directory at the disposition call, not at the close.
        private static bool IsDeletableDirectory(WinFile FileObj)
        {
            if (!FileObj.Directory)
                return true;

            WindowsFileStream Stream = FileObj.GetFileStream();
            return Stream == null || Stream.IsDirectoryEmpty;
        }

        private static NTSTATUS HandleFileDispositionInformationEx(BinaryEmulator Instance, ulong FileHandle, WinFile FileObj, ulong IoStatusBlock, ulong FileInformation, uint Length)
        {
            if (Length < FileDispositionInformationExSize)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INFO_LENGTH_MISMATCH, 0);
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;
            }

            if (!HasDeleteAccess(Instance, FileHandle))
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_ACCESS_DENIED, 0);
                return NTSTATUS.STATUS_ACCESS_DENIED;
            }

            uint Flags = ReadUInt32(Instance, FileInformation + 0x00);
            bool Delete = (Flags & FILE_DISPOSITION_DELETE) != 0;

            if (Delete
                && (Flags & FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE) == 0
                && FileObj.GetFileStream()?.IsReadOnly == true)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_CANNOT_DELETE, 0);
                return NTSTATUS.STATUS_CANNOT_DELETE;
            }

            if (Delete && !IsDeletableDirectory(FileObj))
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_DIRECTORY_NOT_EMPTY, 0);
                return NTSTATUS.STATUS_DIRECTORY_NOT_EMPTY;
            }

            FileObj.PosixDelete = (Flags & FILE_DISPOSITION_POSIX_SEMANTICS) != 0;
            Instance.WinHelper.SetFileDeletePending(FileObj, Delete);

            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_SUCCESS, FileDispositionInformationExSize);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT moves a file opened without intermediate buffering only to a sector boundary.
        private static NTSTATUS HandleFilePositionInformation(BinaryEmulator Instance, ulong FileHandle, WinFile FileObj, ulong IoStatusBlock, ulong FileInformation)
        {
            long Position = ReadInt64(Instance, FileInformation + 0x00);
            if (Position < 0 || (FileObj.NoIntermediateBuffering && ((ulong)Position & (WindowsStorageDeviceSupport.BytesPerSector - 1)) != 0))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            using (FileObj.ObjectLock.EnterScope())
                FileObj.Position = Position;

            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_SUCCESS, 0);
            Instance.WinHelper.KernelFileInformation?.NotePosition(FileHandle, FileObj);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS HandleFileModeInformation(BinaryEmulator Instance, WinFile FileObj, ulong IoStatusBlock, ulong FileInformation, uint Length)
        {
            if (Length < FileModeInformationSize)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INFO_LENGTH_MISMATCH, 0);
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;
            }

            // NT keeps write-through as it is on a noncached open.
            const uint SettableBits = WinFile.FILE_WRITE_THROUGH | WinFile.FILE_SEQUENTIAL_ONLY | WinFile.SynchronousModes;
            uint NewMode = ReadUInt32(Instance, FileInformation + 0x00);
            uint Synchronous = NewMode & WinFile.SynchronousModes;
            if ((NewMode & ~SettableBits) != 0 || (Synchronous != 0) != FileObj.Synchronous || Synchronous == WinFile.SynchronousModes)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint Kept = WinFile.FILE_NO_INTERMEDIATE_BUFFERING | (FileObj.NoIntermediateBuffering ? WinFile.FILE_WRITE_THROUGH : 0);
            FileObj.Mode = (NewMode & ~Kept) | (FileObj.Mode & Kept);
            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_SUCCESS, FileModeInformationSize);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS HandleFileSizeInformation(BinaryEmulator Instance, ulong FileHandle, WinFile FileObj, ulong IoStatusBlock, ulong FileInformation, uint Length, bool EndOfFile)
        {
            uint RequiredSize = EndOfFile ? FileEndOfFileInformationSize : FileAllocationInformationSize;
            if (Length < RequiredSize)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INFO_LENGTH_MISMATCH, 0);
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;
            }

            if (FileObj.Directory)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_FILE_IS_A_DIRECTORY, 0);
                return NTSTATUS.STATUS_FILE_IS_A_DIRECTORY;
            }

            if (!HasWriteDataAccess(Instance, FileHandle))
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_ACCESS_DENIED, 0);
                return NTSTATUS.STATUS_ACCESS_DENIED;
            }

            long Size = ReadInt64(Instance, FileInformation + 0x00);
            if (Size < 0)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_INVALID_PARAMETER, 0);
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            WindowsFileStream Stream = FileObj.GetFileStream(true);
            if (Stream == null)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_ACCESS_DENIED, 0);
                return NTSTATUS.STATUS_ACCESS_DENIED;
            }

            try
            {
                // An allocation size only reserves. It trims below the end of file and never extends it.
                if (!EndOfFile)
                {
                    if (Size >= Stream.Length)
                    {
                        Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_SUCCESS, RequiredSize);
                        return NTSTATUS.STATUS_SUCCESS;
                    }
                }

                NTSTATUS Cut = Size < Stream.Length ? Instance.WinHelper.CheckFileCut(FileObj.Path) : NTSTATUS.STATUS_SUCCESS;
                if (Cut == NTSTATUS.STATUS_PENDING)
                    return Cut;

                if (Cut != NTSTATUS.STATUS_SUCCESS)
                {
                    Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, Cut, 0);
                    return Cut;
                }

                Stream.SetLength(Size);
            }
            catch (Exception Ex)
            {
                NTSTATUS Refused = WinSysHelper.StatusOfHostFile(Ex, NTSTATUS.STATUS_ACCESS_DENIED);
                if (Refused == NTSTATUS.STATUS_ACCESS_DENIED)
                    Utils.LogError($"[NtSetInformationFile] end of file on {FileObj.Path}: {Ex.Message}");
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, Refused, 0);
                return Refused;
            }

            FileObj.Real = true;

            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_SUCCESS, RequiredSize);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static void UpdateOpenFilePaths(BinaryEmulator Instance, string SourcePath, string TargetPath, bool DirectoryRename)
        {
            if (string.IsNullOrEmpty(SourcePath) || string.IsNullOrEmpty(TargetPath))
                return;

            foreach (WinFile FileObj in Instance.WinHelper.WinFiles)
            {
                if (FileObj is not { Unlinked: false } || string.IsNullOrEmpty(FileObj.Path))
                    continue;

                if (DirectoryRename)
                {
                    if (string.Equals(FileObj.Path, SourcePath, StringComparison.OrdinalIgnoreCase))
                    {
                        FileObj.Rename(TargetPath);
                        Instance.WinHelper.RetargetOpenFile(FileObj);
                        continue;
                    }

                    string Prefix = SourcePath.EndsWith("\\", StringComparison.Ordinal) ? SourcePath : SourcePath + "\\";
                    if (FileObj.Path.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        string Suffix = FileObj.Path.Substring(Prefix.Length);
                        string NewPrefix = TargetPath.EndsWith("\\", StringComparison.Ordinal) ? TargetPath : TargetPath + "\\";
                        FileObj.Rename(NewPrefix + Suffix);
                        Instance.WinHelper.RetargetOpenFile(FileObj);
                    }

                    continue;
                }

                if (string.Equals(FileObj.Path, SourcePath, StringComparison.OrdinalIgnoreCase))
                {
                    FileObj.Rename(TargetPath);
                    Instance.WinHelper.RetargetOpenFile(FileObj);
                }
            }
        }

        // An entry that only the read layer has gets one in the write store, whose name the guest then sees.
        private static bool ChangeNameCase(string SourcePath, string TargetPath, bool DirectoryMove)
        {
            string SourceVirtual = GeneralHelper.IO.ResolveVirtualHostPath(SourcePath, BinaryFormat.PE);
            try
            {
                if (!Path.Exists(SourceVirtual))
                {
                    if (string.Equals(SourcePath, TargetPath, StringComparison.Ordinal))
                        return true;

                    using WindowsFileStream SourceStream = WindowsFileStream.FromGuestPath(SourcePath);
                    using WindowsFileStream TargetStream = WindowsFileStream.FromGuestPath(TargetPath, true);
                    if (DirectoryMove)
                        TargetStream.CreateDirectory();
                    else
                        TargetStream.CopyFrom(SourceStream, false);
                    WindowsFileStream.InvalidateGuestPathCache();
                    return true;
                }

                string TargetVirtual = Path.Combine(Path.GetDirectoryName(SourceVirtual), TargetPath.Substring(TargetPath.LastIndexOf('\\') + 1));
                if (DirectoryMove)
                    Directory.Move(SourceVirtual, TargetVirtual);
                else
                    File.Move(SourceVirtual, TargetVirtual);
                WindowsFileStream.InvalidateGuestPathCache();
                return true;
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[NtSetInformationFile] {SourcePath} keeps the case of its name: {Error.Message}");
                return false;
            }
        }

        private static bool MoveVirtualPath(string SourcePath, string TargetPath, bool DirectoryMove, bool OverFile, WindowsFileStream SourceKnown, WindowsFileStream TargetKnown)
        {
            string SourceVirtual = GeneralHelper.IO.ResolveVirtualHostPath(SourcePath, BinaryFormat.PE);
            string TargetVirtual = GeneralHelper.IO.ResolveVirtualHostPath(TargetPath, BinaryFormat.PE);

            // A target that is there has its folder.
            if (!OverFile || !WindowsFileStream.TryGetStoreAttributes(TargetKnown, TargetVirtual, out _))
                TargetVirtual = GeneralHelper.IO.ResolveVirtualHostPath(TargetPath, BinaryFormat.PE, CreateDirectories: true);

            if (string.IsNullOrEmpty(TargetVirtual))
                return false;

            try
            {
                if (DirectoryMove)
                {
                    // The read layer cannot drop an entry, so a directory only there cannot move.
                    if (string.IsNullOrEmpty(SourceVirtual) || !Directory.Exists(SourceVirtual))
                        return false;

                    GeneralHelper.IO.ReplaceWithHostDirectory(SourceVirtual, TargetVirtual);
                    WindowsFileStream.InvalidateGuestPathCache();
                    return true;
                }

                if (WindowsFileStream.TryGetStoreAttributes(SourceKnown, SourceVirtual, out FileAttributes SourceAttributes)
                    && (SourceAttributes & FileAttributes.Directory) == 0)
                {
                    if (OverFile)
                        GeneralHelper.IO.ReplaceHostFile(SourceVirtual, TargetVirtual);
                    else
                        GeneralHelper.IO.MoveToFreeHostName(SourceVirtual, TargetVirtual);
                    WindowsFileStream.InvalidateRemovedEntry(SourceAttributes);
                    return true;
                }

                using WindowsFileStream SourceStream = WindowsFileStream.FromGuestPath(SourcePath);
                using WindowsFileStream TargetStream = WindowsFileStream.FromGuestPath(TargetPath, true);
                TargetStream.CopyFrom(SourceStream, OverFile);
                return true;
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[NtSetInformationFile] {SourcePath} keeps its name, {TargetPath} is not free: {Error.Message}");
                return false;
            }
        }

        private static string ResolveRenameTargetPath(BinaryEmulator Instance, string SourcePath, ulong RootDirectoryHandle, string TargetName)
        {
            string Value = TargetName.Replace('/', '\\').TrimEnd('\0', '\r', '\n');
            if (string.IsNullOrEmpty(Value))
                return null;

            if (RootDirectoryHandle != 0)
            {
                WinFile Root = Instance.WinHelper.GetFileByHandle(RootDirectoryHandle, AccessMask.GiveTemp);
                if (Root == null || string.IsNullOrEmpty(Root.Path))
                    return null;

                string BasePath = Root.Path.EndsWith("\\", StringComparison.Ordinal) ? Root.Path : Root.Path + "\\";
                return CanonicalizeWindowsPath(BasePath + Value.TrimStart('\\'));
            }

            if (LooksAbsoluteWindowsPath(Value))
                return CanonicalizeWindowsPath(Value);

            string SourceDirectory = GetDirectoryName(SourcePath);
            if (string.IsNullOrEmpty(SourceDirectory))
                return CanonicalizeWindowsPath(Value);

            return CanonicalizeWindowsPath(SourceDirectory + "\\" + Value.TrimStart('\\'));
        }

        private static string GetDirectoryName(string PathValue)
        {
            if (string.IsNullOrEmpty(PathValue))
                return null;

            string Value = PathValue.Replace('/', '\\').TrimEnd('\\');
            int LastSlash = Value.LastIndexOf('\\');
            if (LastSlash < 0)
                return null;
            if (LastSlash == 2 && Value.Length >= 3 && Value[1] == ':')
                return Value.Substring(0, 3);
            return Value.Substring(0, LastSlash);
        }

        private static bool LooksAbsoluteWindowsPath(string PathValue)
        {
            if (string.IsNullOrEmpty(PathValue))
                return false;

            if (PathValue.StartsWith("\\??\\", StringComparison.OrdinalIgnoreCase))
                return true;

            if (PathValue.StartsWith("\\\\?\\", StringComparison.OrdinalIgnoreCase))
                return true;

            if (PathValue.StartsWith("\\", StringComparison.Ordinal))
                return true;

            return PathValue.Length >= 3 && char.IsLetter(PathValue[0]) && PathValue[1] == ':' && PathValue[2] == '\\';
        }

        private static string CanonicalizeWindowsPath(string PathValue)
        {
            if (string.IsNullOrEmpty(PathValue))
                return null;

            string Value = PathValue.Replace('/', '\\').Trim();
            if (Value.StartsWith("\\??\\", StringComparison.OrdinalIgnoreCase) || Value.StartsWith("\\\\?\\", StringComparison.OrdinalIgnoreCase))
                Value = Value.Substring(4);

            if (Value.StartsWith("\\", StringComparison.Ordinal) && !(Value.Length >= 3 && char.IsLetter(Value[1]) && Value[2] == ':'))
                Value = "C:" + Value;

            if (Value.Length >= 2 && char.IsLetter(Value[0]) && Value[1] == ':')
            {
                if (Value.Length == 2)
                    Value += "\\";
                else if (Value[2] != '\\')
                    Value = Value.Substring(0, 2) + "\\" + Value.Substring(2).TrimStart('\\');
            }

            List<string> Parts = new List<string>();
            string Relative = Value.Length > 3 ? Value.Substring(3) : string.Empty;
            foreach (string Part in Relative.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (Part == ".")
                    continue;

                if (Part == "..")
                {
                    if (Parts.Count != 0)
                        Parts.RemoveAt(Parts.Count - 1);
                    continue;
                }

                Parts.Add(Part);
            }

            string Prefix = Value.Length >= 2 && Value[1] == ':' ? Value.Substring(0, 2) : "C:";
            if (Parts.Count == 0)
                return Prefix + "\\";

            return Prefix + "\\" + string.Join("\\", Parts);
        }

        private static bool IsSameVolume(string Left, string Right)
        {
            if (string.IsNullOrEmpty(Left) || string.IsNullOrEmpty(Right))
                return false;

            string LeftCanonical = CanonicalizeWindowsPath(Left);
            string RightCanonical = CanonicalizeWindowsPath(Right);
            if (string.IsNullOrEmpty(LeftCanonical) || string.IsNullOrEmpty(RightCanonical))
                return false;

            if (LeftCanonical.Length < 2 || RightCanonical.Length < 2)
                return false;

            return char.ToUpperInvariant(LeftCanonical[0]) == char.ToUpperInvariant(RightCanonical[0]);
        }

        private static bool HasWriteAttributesAccess(BinaryEmulator Instance, ulong FileHandle)
        {
            AccessMask Granted = Instance.WinHelper.HandleManager.GetPermissionsByHandle(FileHandle);

            if ((Granted & AccessMask.GenericAll) == AccessMask.GenericAll)
                return true;
            if ((Granted & AccessMask.FileAllAccess) == AccessMask.FileAllAccess)
                return true;
            if ((Granted & AccessMask.FileWriteAttributes) == AccessMask.FileWriteAttributes)
                return true;
            if ((Granted & AccessMask.GenericWrite) == AccessMask.GenericWrite)
                return true;

            return false;
        }

        private static bool HasDeleteAccess(BinaryEmulator Instance, ulong FileHandle)
        {
            AccessMask Granted = Instance.WinHelper.HandleManager.GetPermissionsByHandle(FileHandle);

            if ((Granted & AccessMask.GenericAll) == AccessMask.GenericAll)
                return true;
            if ((Granted & AccessMask.FileAllAccess) == AccessMask.FileAllAccess)
                return true;
            if ((Granted & AccessMask.Delete) == AccessMask.Delete)
                return true;

            return false;
        }

        private static bool HasWriteDataAccess(BinaryEmulator Instance, ulong FileHandle)
        {
            AccessMask Granted = Instance.WinHelper.HandleManager.GetPermissionsByHandle(FileHandle);

            if ((Granted & AccessMask.GenericAll) == AccessMask.GenericAll)
                return true;
            if ((Granted & AccessMask.FileAllAccess) == AccessMask.FileAllAccess)
                return true;
            if ((Granted & AccessMask.FileWriteData) == AccessMask.FileWriteData)
                return true;
            if ((Granted & AccessMask.GenericWrite) == AccessMask.GenericWrite)
                return true;
            if ((Granted & AccessMask.FileAppendData) == AccessMask.FileAppendData)
                return true;

            return false;
        }

        private static uint ReadUInt32(BinaryEmulator Instance, ulong Address)
        {
            return Instance._emulator.ReadMemoryUInt(Address);
        }

        private static ulong ReadUInt64(BinaryEmulator Instance, ulong Address)
        {
            return Instance._emulator.ReadMemoryULong(Address);
        }

        private static long ReadInt64(BinaryEmulator Instance, ulong Address)
        {
            return unchecked((long)Instance._emulator.ReadMemoryULong(Address));
        }

        private static string ReadUnicodeString(BinaryEmulator Instance, ulong Address, uint Length)
        {
            if (Length == 0)
                return string.Empty;

            Span<byte> Data = Instance.WinHelper.ReadMemorySpan(Address, Length);
            if (Data.Length == 0)
                return string.Empty;

            return Encoding.Unicode.GetString(Data).TrimEnd('\0');
        }
    }
}
