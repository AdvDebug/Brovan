using System;
using System.Buffers.Binary;
using Brovan;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtQueryAttributesFile : IWinSyscall
    {

        // FILE_BASIC_INFORMATION is 0x28 on x64 (40 bytes).
        private const uint FileBasicInformationSize = 0x28;

        // FILE_NETWORK_OPEN_INFORMATION is 0x38 on both x64 and x86.
        private const uint FileNetworkOpenInformationSize = 0x38;

        public WinSyscallDomain Domain => WinSyscallDomain.Resolved;

        public WinSyscallDomain ResolveDomain(BinaryEmulator Instance) => ResolveQuery(Instance, NetworkOpen: false);

        public NTSTATUS Handle(BinaryEmulator Instance) => Query(Instance, NetworkOpen: false);

        // A query by path reads no table KernelLock guards, so only its output's page probe decides.
        internal static WinSyscallDomain ResolveQuery(BinaryEmulator Instance, bool NetworkOpen)
        {
            ulong FileInformationPtr = Instance.WinHelper.GetArg(1);
            return FileInformationPtr != 0 &&
                   Instance.WinHelper.IsAccessibleUserRange(FileInformationPtr, NetworkOpen ? FileNetworkOpenInformationSize : FileBasicInformationSize, Write: true)
                ? WinSyscallDomain.Self
                : WinSyscallDomain.KernelLock;
        }

        internal static NTSTATUS Query(BinaryEmulator Instance, bool NetworkOpen)
        {
            string SyscallName = NetworkOpen ? nameof(NtQueryFullAttributesFile) : nameof(NtQueryAttributesFile);
            using GeneralHelper.IO.ProbeScope Scope = GeneralHelper.IO.BeginProbeScope();
            ulong ObjectAttributesPtr = Instance.WinHelper.GetArg(0);
            ulong FileInformationPtr = Instance.WinHelper.GetArg(1);

            // WOW64 gives NT an aligned buffer of its own.
            if (Instance.WinHelper.PointerSize == 8 && (FileInformationPtr & 7) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            NTSTATUS Probed = Instance.WinHelper.ProbeForWrite(FileInformationPtr, NetworkOpen ? FileNetworkOpenInformationSize : FileBasicInformationSize);
            if (Probed != NTSTATUS.STATUS_SUCCESS)
                return Probed;

            NTSTATUS Status = Find(Instance, ObjectAttributesPtr, out string EmulatedPath, out _, out GeneralHelper.IO.HostEntryData Data);
            if (Status != NTSTATUS.STATUS_SUCCESS)
            {
                if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                    Instance.TriggerEventMessage($"[!] {SyscallName}: \"{EmulatedPath}\" gives {Status}.", LogFlags.Syscall);
                return Status;
            }

            FileAttributes Attributes = Data.Attributes;
            ulong EndOfFile = 0;
            if (NetworkOpen)
            {
                if ((Attributes & FileAttributes.Directory) == 0)
                    EndOfFile = (ulong)Math.Max(Data.Length, 0);

                if (Attributes == 0)
                    Attributes = FileAttributes.Normal;
            }

            if (!WriteInformation(Instance, FileInformationPtr, NetworkOpen, Data.CreationTime, Data.LastAccessTime, Data.LastWriteTime, EndOfFile, Attributes))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                Instance.TriggerEventMessage($"[+] {SyscallName}: \"{EmulatedPath}\".", LogFlags.Syscall);

            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS Find(BinaryEmulator Instance, ulong ObjectAttributesPtr, out string EmulatedPath, out string HostPath,
            out GeneralHelper.IO.HostEntryData Data)
        {
            EmulatedPath = null;
            HostPath = null;
            Data = default;
            if (ObjectAttributesPtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.WinHelper.TryReadObjectAttributesName(ObjectAttributesPtr, out ulong AttributesRoot, out string Name, out string FullName, out NTSTATUS ObjectNameStatus))
                return ObjectNameStatus;

            if (string.IsNullOrEmpty(Name))
                return NTSTATUS.STATUS_OBJECT_NAME_INVALID;

            if (AttributesRoot == 0 && GuestNamedPipe.TryQueryAttributes(Instance, FullName, out NTSTATUS PipeStatus))
            {
                EmulatedPath = FullName;
                Data = new GeneralHelper.IO.HostEntryData(FileAttributes.Normal, 0, 0, 0, 0);
                return PipeStatus;
            }

            EmulatedPath = Instance.WinHelper.ResolveWindowsFilePath(FullName, AttributesRoot);
            if (string.IsNullOrEmpty(EmulatedPath))
                return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

            if (Instance.WinHelper.IsMissingDrive(EmulatedPath))
                return NTSTATUS.STATUS_OBJECT_PATH_NOT_FOUND;

            if (Instance.WinHelper.IsNameDeletePending(EmulatedPath))
                return NTSTATUS.STATUS_DELETE_PENDING;

            bool Found;
            bool Readable;
            bool ParentExists;
            using (Instance.WinHelper.LeaveKernelLock())
                Found = LookUpHostAttributes(EmulatedPath, out Readable, out HostPath, out Data, out ParentExists);

            if (!Found)
            {
                if (!Readable)
                    return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

                if (!Instance.WinHelper.IsSyntheticDirectory(EmulatedPath))
                    return ParentExists ? NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND : NTSTATUS.STATUS_OBJECT_PATH_NOT_FOUND;

                long Now = DateTime.UtcNow.ToFileTimeUtc();
                Data = new GeneralHelper.IO.HostEntryData(FileAttributes.Directory, Now, Now, Now, 0);
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static bool LookUpHostAttributes(string EmulatedPath, out bool Readable, out string HostPath, out GeneralHelper.IO.HostEntryData Data,
            out bool ParentExists)
        {
            using WindowsFileStream Stream = WindowsFileStream.FromGuestPath(EmulatedPath);
            GeneralHelper.IO.HostEntryKind Kind = Stream.QueryWriteStore(out Data);
            bool FolderSeen = Kind == GeneralHelper.IO.HostEntryKind.Missing;
            if (IsEntry(Kind))
            {
                Readable = true;
                HostPath = Stream.WriteHostPath;
                ParentExists = true;
                return true;
            }

            HostPath = null;
            bool ReadsWriteStore = Stream.ReadsWriteStore;
            Readable = ReadsWriteStore || !string.IsNullOrEmpty(Stream.ReadHostPath);
            if (Readable && !ReadsWriteStore)
            {
                HostPath = Stream.ReadHostPath;
                Kind = GeneralHelper.IO.QueryHostEntry(HostPath, out Data);
                FolderSeen |= Kind == GeneralHelper.IO.HostEntryKind.Missing;
            }

            bool Found = IsEntry(Kind);
            if (GeneralHelper.IsWindows && Kind == GeneralHelper.IO.HostEntryKind.Unknown && Readable && !FolderSeen)
            {
                GeneralHelper.IO.ForgetScopedProbes();
                FolderSeen = GeneralHelper.IO.QueryHostEntry(Stream.ReadHostPath, out _) == GeneralHelper.IO.HostEntryKind.Missing;
            }

            ParentExists = Found || !Readable || FolderSeen || NtCreateFile.ParentDirectoryExists(EmulatedPath);
            return Found;
        }

        private static bool IsEntry(GeneralHelper.IO.HostEntryKind Kind) => Kind is GeneralHelper.IO.HostEntryKind.File or GeneralHelper.IO.HostEntryKind.Directory;

        private static bool WriteInformation(BinaryEmulator Instance, ulong FileInformationPtr, bool NetworkOpen, long CreationTime, long LastAccessTime,
            long LastWriteTime, ulong EndOfFile, FileAttributes Attributes)
        {
            Span<byte> Buffer = stackalloc byte[(int)FileNetworkOpenInformationSize];
            BinaryPrimitives.WriteInt64LittleEndian(Buffer, CreationTime);
            BinaryPrimitives.WriteInt64LittleEndian(Buffer.Slice(0x08), LastAccessTime);
            BinaryPrimitives.WriteInt64LittleEndian(Buffer.Slice(0x10), LastWriteTime);
            BinaryPrimitives.WriteInt64LittleEndian(Buffer.Slice(0x18), LastWriteTime);

            if (!NetworkOpen)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x20), (uint)Attributes);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x24), 0);
                return Instance.WriteMemory(FileInformationPtr, Buffer.Slice(0, (int)FileBasicInformationSize));
            }

            ulong AllocationSize = EndOfFile == 0 ? 0UL : (EndOfFile + 0xFFF) & ~0xFFFUL;
            BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x20), AllocationSize);
            BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x28), EndOfFile);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x30), (uint)Attributes);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x34), 0);
            return Instance.WriteMemory(FileInformationPtr, Buffer);
        }

    }
}
