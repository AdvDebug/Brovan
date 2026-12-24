using System;
using System.IO;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtCreateSection : IWinSyscall
    {
        private const uint SEC_IMAGE = 0x01000000;
        private const uint SEC_RESERVE = 0x04000000;
        private const uint SEC_COMMIT = 0x08000000;
        private const uint PAGE_READWRITE = 0x04;
        private const uint PAGE_EXECUTE = 0x10;
        private const uint PAGE_EXECUTE_READ = 0x20;
        private const uint PAGE_EXECUTE_READWRITE = 0x40;
        private const uint PAGE_EXECUTE_WRITECOPY = WinSysHelper.PAGE_EXECUTE_WRITECOPY;

        // The copy runs under KernelLock.
        private const ulong MaxCopiedFileBytes = uint.MaxValue;

        private const AccessMask ExecuteDataAccess = AccessMask.GenericAll | AccessMask.MaximumAllowed | AccessMask.GenericExecute | AccessMask.FileExecute;

        // Write-copy uses private pages and needs no file write access.
        private static bool HasFileAccess(AccessMask Granted, uint Protection)
        {
            bool Read = (Granted & WinFile.ReadDataAccess) != 0;
            bool Write = (Granted & WinFile.WriteDataAccess) != 0;
            bool Execute = (Granted & ExecuteDataAccess) != 0;
            return (Protection & 0xFF) switch
            {
                PAGE_READWRITE => Read && Write,
                PAGE_EXECUTE => Execute,
                PAGE_EXECUTE_READ or PAGE_EXECUTE_WRITECOPY => Read && Execute,
                PAGE_EXECUTE_READWRITE => Read && Write && Execute,
                _ => Read,
            };
        }

        // NT, as tests/named_section_status.c measured it: allocation attributes that name no kind of section fail with
        // parameter 6, and a section with no file and no size fails with parameter 4. Both come before the name is looked
        // up, so an existing name does not answer them.
        internal static NTSTATUS CheckBeforeName(uint AllocationAttributes, bool HasFile, ulong Size)
        {
            if ((AllocationAttributes & (SEC_COMMIT | SEC_RESERVE | SEC_IMAGE)) == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER_6;

            return !HasFile && Size == 0 ? NTSTATUS.STATUS_INVALID_PARAMETER_4 : NTSTATUS.STATUS_SUCCESS;
        }

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            using GeneralHelper.IO.ProbeScope Scope = GeneralHelper.IO.BeginProbeScope();
            ulong SectionHandlePtr = Instance.WinHelper.GetArg(0);
            ulong DesiredAccess = (uint)Instance.WinHelper.GetArg(1);
            ulong ObjectAttributesPtr = Instance.WinHelper.GetArg(2);
            ulong MaximumSizePtr = Instance.WinHelper.GetArg(3);
            uint SectionPageProtection = (uint)Instance.WinHelper.GetArg(4);
            uint AllocationAttributes = (uint)Instance.WinHelper.GetArg(5);
            ulong FileHandle = Instance.WinHelper.GetArg(6);

            if (SectionHandlePtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.IsRegionMapped(SectionHandlePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS NameStatus = Instance.WinHelper.ReadCreateObjectName(ObjectAttributesPtr, out string FullName, out uint ObjectAttributes, out ulong DescriptorPtr);
            if (NameStatus != NTSTATUS.STATUS_SUCCESS)
                return NameStatus;

            if (!ObjectSecurity.TryCapture(Instance, HandleType.SectionHandle, DescriptorPtr, out byte[]? Descriptor, out NTSTATUS CaptureStatus))
                return CaptureStatus;

            ulong Size = 0;
            if (MaximumSizePtr != 0)
            {
                if (!Instance.IsRegionMapped(MaximumSizePtr, 8))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                Size = Instance._emulator.ReadMemoryULong(MaximumSizePtr);
            }

            NTSTATUS Early = CheckBeforeName(AllocationAttributes, FileHandle != 0, Size);
            if (Early != NTSTATUS.STATUS_SUCCESS)
                return Early;

            if (!Instance.WinHelper.TryLookupNameForCreate(FullName, ObjectAttributes, out WinSection? Existing, out NameStatus))
                return NameStatus;

            bool Inherit = (ObjectAttributes & WinSysHelper.OBJ_INHERIT) != 0;

            // NT answers an existing name with its own section at its own size, whatever size was asked.
            if (Existing != null)
            {
                AccessMask Granted = (AccessMask)(uint)DesiredAccess;
                NTSTATUS Allowed = ObjectSecurity.CheckOpen(NtQueryInformationToken.EffectiveToken(Instance), HandleType.SectionHandle, ObjectSecurity.Find(Instance, Existing), ref Granted);
                if (Allowed != NTSTATUS.STATUS_SUCCESS)
                    return Allowed;

                WinHandle ExistingHandle = Instance.WinHelper.OpenObjectHandle(Existing, Granted);
                if (Inherit)
                    Instance.WinHelper.HandleManager.SetHandleFlags(ExistingHandle.Handle, ObjectHandleFlags.Inherit);

                if (Instance.WinHelper.PublishNewHandle(SectionHandlePtr, ExistingHandle.Handle) != NTSTATUS.STATUS_SUCCESS)
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                    Instance.TriggerEventMessage($"[+] NtCreateSection: Name=\"{FullName}\", Handle=0x{ExistingHandle.Handle:X} (reused).", LogFlags.Syscall);

                return NameStatus;
            }

            bool IsImage = (AllocationAttributes & SEC_IMAGE) != 0;
            if (!SharedObjectClient.Covers(Instance, FullName))
                return CreateLocal();

            // A pagefile section with a name of the session keeps its memory where every member can map it.
            if (FileHandle == 0 && !IsImage && (AllocationAttributes & SEC_RESERVE) == 0)
            {
                SharedDisposition Disposition = (ObjectAttributes & WinSysHelper.OBJ_OPENIF) != 0 ? SharedDisposition.OpenIf : SharedDisposition.Create;
                return SharedObjectClient.CreateOrOpenSection(Instance, FullName, ObjectAttributes, Disposition, Size, SectionPageProtection, AllocationAttributes,
                    Descriptor, (AccessMask)(uint)DesiredAccess, SectionHandlePtr);
            }

            // A section made from a file, an image section and a reserved section stay in this process.
            return SharedObjectClient.CheckKind(Instance, FullName, ObjectAttributes, () =>
            {
                using GeneralHelper.IO.ProbeScope Later = GeneralHelper.IO.BeginProbeScope();
                return CreateLocal();
            });

            NTSTATUS CreateLocal()
            {
                string Path = null;
                WindowsFileStream Source = null;
                WinFile Grow = null;

                if (FileHandle != 0)
                {
                    WinFile FileObj = Instance.WinHelper.GetFileByHandle(FileHandle, AccessMask.GiveTemp);
                    if (FileObj == null)
                        return NTSTATUS.STATUS_INVALID_HANDLE;

                    Path = FileObj.Path;

                    if (!IsImage)
                    {
                        if (!HasFileAccess(Instance.WinHelper.HandleManager.GetPermissionsByHandle(FileHandle), SectionPageProtection))
                            return NTSTATUS.STATUS_ACCESS_DENIED;
                        if (FileObj.Directory)
                            return NTSTATUS.STATUS_INVALID_FILE_FOR_SECTION;
                    }

                    WindowsFileStream Stream = string.IsNullOrEmpty(Path) ? null : FileObj.GetFileStream();
                    if (Stream != null && Stream.ExistsAsFile)
                    {
                        ulong FileSize = (ulong)Stream.Length;
                        if (IsImage)
                        {
                            if (FileSize != 0)
                                Size = FileSize;
                        }
                        else
                        {
                            if (Size == 0)
                            {
                                if (FileSize == 0)
                                    return NTSTATUS.STATUS_MAPPED_FILE_SIZE_ZERO;
                                Size = FileSize;
                            }
                            else if (Size > FileSize)
                            {
                                if ((SectionPageProtection & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) == 0)
                                    return NTSTATUS.STATUS_SECTION_TOO_BIG;
                                Grow = FileObj;
                            }

                            if (FileSize != 0)
                                Source = Stream;
                        }
                    }
                }

                if (Size == 0)
                    return IsImage ? NTSTATUS.STATUS_FILE_INVALID : NTSTATUS.STATUS_INVALID_PARAMETER;

                bool IsReserveOnly = (AllocationAttributes & SEC_RESERVE) != 0 && FileHandle == 0;

                if (Size > uint.MaxValue && IsImage)
                    return NTSTATUS.STATUS_NO_MEMORY;

                // NT's answers for sizes that no machine can back.
                if (Size >= 1UL << 62)
                    return IsReserveOnly && Size <= ~0xFFFUL ? NTSTATUS.STATUS_INSUFFICIENT_RESOURCES : NTSTATUS.STATUS_SECTION_TOO_BIG;

                IntPtr Storage = IntPtr.Zero;
                string SharedMemoryPath = null;
                SectionFill Fill = null;
                if (!IsImage && !IsReserveOnly)
                {
                    ulong StorageSize = Instance.AlignToPageSize(Size);
                    ulong FileSize = Source != null ? (ulong)Source.Length : 0;
                    bool FitsCopy = Math.Min(FileSize, StorageSize) <= MaxCopiedFileBytes;
                    if (!FitsCopy && !SectionFill.HasRoom(Instance))
                        return RefuseCopy(Source);

                    // Cheaper than moving the pages and every view at the spawn.
                    if (Inherit && Size <= WinSysHelper.MaxSessionSectionBytes)
                        Storage = Instance.WinHelper.AllocateSessionStorage(StorageSize, out SharedMemoryPath);

                    if (Storage == IntPtr.Zero)
                        Storage = Instance._emulator.AllocateSharedStorage(StorageSize);

                    if (Storage == IntPtr.Zero)
                        return NTSTATUS.STATUS_COMMITMENT_LIMIT;

                    // After the storage, so a section that finds no memory leaves its file as it was.
                    if (Grow != null && !TrySetFileSize(Grow, Size))
                    {
                        Instance._emulator.ReleaseSharedStorage(Storage);
                        return NTSTATUS.STATUS_ACCESS_DENIED;
                    }

                    // Session storage is mapped by another process that does not fill it, so it holds the whole file.
                    bool Lazy = Source != null && SharedMemoryPath == null && SectionFill.TryCreate(Instance, Source, Storage, StorageSize, out Fill);

                    if (!Lazy && !FitsCopy)
                    {
                        Instance._emulator.ReleaseSharedStorage(Storage);
                        if (Grow != null)
                            TrySetFileSize(Grow, FileSize);
                        return RefuseCopy(Source);
                    }

                    // The last mapped page includes file bytes past the section size.
                    if (Source != null && !Lazy && !CopyToStorage(Source, Storage, StorageSize))
                    {
                        Instance._emulator.ReleaseSharedStorage(Storage);
                        return NTSTATUS.STATUS_ACCESS_VIOLATION;
                    }
                }

                WinSection Section = Instance.WinHelper.CreateUnopenedSection(FullName, Size, SectionPageProtection, AllocationAttributes, Path, 0, Storage, SharedMemoryPath, Fill);
                ObjectSecurity.Keep(Instance.WinHelper, Section, Descriptor);
                WinHandle Handle = Instance.WinHelper.OpenSectionHandle(Section, FullName, (AccessMask)(uint)DesiredAccess);
                if (Inherit)
                    Instance.WinHelper.HandleManager.SetHandleFlags(Handle.Handle, ObjectHandleFlags.Inherit);

                if (Instance.WinHelper.PublishNewHandle(SectionHandlePtr, Handle.Handle) != NTSTATUS.STATUS_SUCCESS)
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                    Instance.TriggerEventMessage($"[+] NtCreateSection: Name=\"{FullName}\", Handle=0x{Handle.Handle:X}, Size=0x{Size:X}, Attr=0x{AllocationAttributes:X}, Prot=0x{SectionPageProtection:X}, File=0x{FileHandle:X}.", LogFlags.Syscall);

                return NTSTATUS.STATUS_SUCCESS;
            }
        }

        private static NTSTATUS RefuseCopy(WindowsFileStream Source)
        {
            Utils.LogError($"[NtCreateSection] \"{Source.GuestPath}\" is too large to copy, and its file cannot be read as views map it.");
            return NTSTATUS.STATUS_COMMITMENT_LIMIT;
        }

        private static bool TrySetFileSize(WinFile File, ulong Size)
        {
            WindowsFileStream Writable = File.GetFileStream(true);
            if (Writable == null)
                return false;

            try
            {
                Writable.SetLength((long)Size);
                File.Real = true;
                return true;
            }
            catch (Exception Ex)
            {
                Utils.LogError($"[NtCreateSection] Setting the size of \"{File.Path}\" to 0x{Size:X} failed: {Ex.Message}");
                return false;
            }
        }

        internal static unsafe bool CopyToStorage(WindowsFileStream Source, IntPtr Storage, ulong Size)
        {
            try
            {
                ulong Offset = 0;

                while (Offset < Size)
                {
                    int Want = (int)Math.Min(Size - Offset, (ulong)NtReadFile.IoChunkBytes);
                    int Read = Source.ReadAt((long)Offset, new Span<byte>((byte*)Storage + Offset, Want));
                    if (Read <= 0)
                        break;

                    Offset += (ulong)Read;
                }

                return true;
            }
            catch (Exception Ex) when (Ex is IOException || Ex is UnauthorizedAccessException)
            {
                Utils.LogError($"[NtCreateSection] Reading \"{Source.GuestPath}\" into section storage failed: {Ex.Message}");
                return false;
            }
        }
    }
}