using System;
using System.Buffers.Binary;
using System.IO;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtQueryInformationByName : IWinSyscall
    {
        private const uint FileStatInformation = 68;
        private const uint FileStatLxInformation = 70;
        private const uint FileCaseSensitiveInformation = 71;
        private const uint FileStatBasicInformation = 77;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ObjectAttributes = Instance.WinHelper.GetArg(0);
            ulong IoStatusBlock = Instance.WinHelper.GetArg(1);
            ulong FileInformation = Instance.WinHelper.GetArg(2);
            uint Length = Instance.WinHelper.GetArg32(3);
            uint Class = Instance.WinHelper.GetArg32(4);

            // WOW64 gives NT an aligned buffer of its own.
            bool Realigned = Instance.IsX86Guest && (FileInformation & 7) != 0;
            NTSTATUS Status = NtQueryInformationFile.ValidateParameters(Instance, IoStatusBlock, FileInformation, Length, Class, Realigned);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Class is not (FileStatInformation or FileStatLxInformation or FileCaseSensitiveInformation or FileStatBasicInformation))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            using GeneralHelper.IO.ProbeScope Scope = GeneralHelper.IO.BeginProbeScope();
            Status = NtQueryAttributesFile.Find(Instance, ObjectAttributes, out string Path, out string HostPath, out GeneralHelper.IO.HostEntryData Data);

            if (Status != NTSTATUS.STATUS_SUCCESS)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, Status, 0);
                return Status;
            }

            Span<byte> Buffer = stackalloc byte[NtQueryInformationFile.QueryOperationLength[(int)Class]];
            Buffer.Clear();
            if (Class != FileCaseSensitiveInformation)
            {
                using (Instance.WinHelper.LeaveKernelLock())
                    WriteStat(Buffer, Path, HostPath, Data);
            }

            if (Class == FileStatBasicInformation)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x44), NtQueryVolumeInformationFile.FILE_DEVICE_DISK);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x48), NtQueryVolumeInformationFile.FILE_DEVICE_SECURE_OPEN);
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x50), WindowsStorageDeviceSupport.VolumeSerialNumber);
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x58), WinFile.MakeFileId(Path));
            }
            else if (Class != FileCaseSensitiveInformation)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x44), (uint)AccessMask.FileAllAccess);
            }

            if (!Instance.WriteMemory(FileInformation, Buffer))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlock, NTSTATUS.STATUS_SUCCESS, (uint)Buffer.Length);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // The three stat classes share their layout up to the link count.
        private static void WriteStat(Span<byte> Buffer, string Path, string HostPath, in GeneralHelper.IO.HostEntryData Data)
        {
            long EndOfFile = 0;
            long AllocationSize = 0;
            if ((Data.Attributes & FileAttributes.Directory) == 0)
            {
                EndOfFile = Math.Max(Data.Length, 0);
                if (!GeneralHelper.IO.TryGetHostAllocationSize(HostPath, out AllocationSize))
                    AllocationSize = (EndOfFile + 0xFFF) & ~0xFFFL;
            }

            BinaryPrimitives.WriteUInt64LittleEndian(Buffer, WinFile.MakeFileId(Path));
            BinaryPrimitives.WriteInt64LittleEndian(Buffer.Slice(0x08), Data.CreationTime);
            BinaryPrimitives.WriteInt64LittleEndian(Buffer.Slice(0x10), Data.LastAccessTime);
            BinaryPrimitives.WriteInt64LittleEndian(Buffer.Slice(0x18), Data.LastWriteTime);
            BinaryPrimitives.WriteInt64LittleEndian(Buffer.Slice(0x20), Data.LastWriteTime);
            BinaryPrimitives.WriteInt64LittleEndian(Buffer.Slice(0x28), AllocationSize);
            BinaryPrimitives.WriteInt64LittleEndian(Buffer.Slice(0x30), EndOfFile);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x38), (uint)(Data.Attributes == 0 ? FileAttributes.Normal : Data.Attributes));
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x40), 1);
        }
    }
}
