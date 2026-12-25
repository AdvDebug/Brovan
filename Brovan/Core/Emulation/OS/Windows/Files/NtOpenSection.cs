using System;
using System.IO;
using Brovan.Core.Emulation.OS.Windows.RPC.Ports;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtOpenSection : IWinSyscall
    {
        private const uint SEC_IMAGE = 0x01000000;
        private const uint PAGE_EXECUTE_READ = 0x20;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            using GeneralHelper.IO.ProbeScope Scope = GeneralHelper.IO.BeginProbeScope();
            ulong SectionHandlePtr = Instance.WinHelper.GetArg(0);
            AccessMask DesiredAccess = (AccessMask)Instance.WinHelper.GetArg(1);
            ulong ObjectAttributesPtr = Instance.WinHelper.GetArg(2);

            if (SectionHandlePtr == 0 || ObjectAttributesPtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.IsRegionMapped(SectionHandlePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Instance.WinHelper.TryReadObjectAttributesName(ObjectAttributesPtr, out ulong AttributesRoot, out uint OpenAttributes, out string Name, out string FullName, out NTSTATUS ObjectNameStatus))
                return ObjectNameStatus;

            if (string.IsNullOrEmpty(Name))
                return NTSTATUS.STATUS_OBJECT_NAME_INVALID;

            // Normalize \Sessions\X\Windows\SharedSection into a single object.
            if (IsWindowsSharedSection(FullName))
            {
                FullName = "\\Windows\\SharedSection";
                Name = "SharedSection";
            }

            uint AllocationAttributes = 0;
            uint SectionPageProtection = 0;

            string ResolvedKnownDllBackingPath = null;

            if (IsKnownDllPath(Instance, AttributesRoot, FullName))
            {
                ResolvedKnownDllBackingPath = ResolveKnownDllBackingPath(Instance, AttributesRoot, FullName, Name);
                if (ResolvedKnownDllBackingPath == null)
                    return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

                AllocationAttributes = SEC_IMAGE;
                SectionPageProtection = PAGE_EXECUTE_READ;
            }

            bool Inherit = (OpenAttributes & WinSysHelper.OBJ_INHERIT) != 0;

            if (!Instance.WinHelper.TryLookupNameForOpen(FullName, OpenAttributes, out WinSection? Existing, out NTSTATUS Lookup) &&
                Lookup == NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH)
                return Lookup;

            Existing ??= Instance.WinHelper.FindSectionByName(FullName, Name);
            if (Existing == null && RunningObjectTable.IsHintTable(FullName) && (Existing = RunningObjectTable.OpenHintTable(Instance)) == null)
                return NTSTATUS.STATUS_COMMITMENT_LIMIT;

            if (Existing != null)
            {
                if (Existing.IsImage && Existing.ImageSectionId == 0 && !string.IsNullOrEmpty(ResolvedKnownDllBackingPath))
                {
                    WindowsFileStream KnownDllStream = WindowsFileStream.FromGuestPath(ResolvedKnownDllBackingPath);
                    string? HostPath = WinSysHelper.ImageHostPathOf(KnownDllStream);
                    using (Instance.AddressSpace.Hold())
                    {
                        Existing.Path = ResolvedKnownDllBackingPath;
                        Existing.ImageHostPath = HostPath;
                        Instance.WinHelper.AttachImageSectionIdentity(Existing, ResolvedKnownDllBackingPath);
                    }

                    Existing.FileStream?.Dispose();
                    Existing.FileStream = KnownDllStream;
                }

                AccessMask Granted = DesiredAccess;
                NTSTATUS Allowed = ObjectSecurity.CheckOpen(NtQueryInformationToken.EffectiveToken(Instance), HandleType.SectionHandle, ObjectSecurity.Find(Instance, Existing), ref Granted);
                if (Allowed != NTSTATUS.STATUS_SUCCESS)
                    return Allowed;

                WinHandle ExistingHandle = Instance.WinHelper.OpenObjectHandle(Existing, Granted, WinSysHelper.NewHandleFlagsOf(OpenAttributes));
                if (Instance.WinHelper.PublishNewHandle(SectionHandlePtr, ExistingHandle.Handle) != NTSTATUS.STATUS_SUCCESS)
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                    Instance.TriggerEventMessage($"[+] NtOpenSection: Name=\"{Name}\", FullName=\"{FullName}\", Handle=0x{ExistingHandle.Handle:X} (reused).", LogFlags.Syscall);

                return NTSTATUS.STATUS_SUCCESS;
            }

            // A name of the session that this process does not hold is a section of another process, or nothing.
            if (SharedObjectClient.Covers(Instance, FullName))
                return SharedObjectClient.CreateOrOpenSection(Instance, FullName, OpenAttributes, SharedDisposition.Open, 0, 0, 0, null, DesiredAccess, SectionHandlePtr);

            if (IsWindowsSharedSection(FullName))
            {
                ulong SharedSectionSize = 0x10000;

                ulong SharedSectionAddress = Instance.MapUniqueAddress((uint)SharedSectionSize, MemoryProtection.ReadWrite);

                if (SharedSectionAddress == 0)
                    return NTSTATUS.STATUS_NO_MEMORY;

                WinHandle SharedSectionHandle = Instance.WinHelper.CreateSectionHandle(FullName, SharedSectionSize, (uint)Instance.WinHelper.ConvertInternalToWinProtect(MemoryProtection.ReadWrite), 0, null, SharedSectionAddress, DesiredAccess);
                if (Inherit)
                    Instance.WinHelper.HandleManager.SetHandleFlags(SharedSectionHandle.Handle, ObjectHandleFlags.Inherit);

                if (!Instance.WinHelper.WritePointer(SectionHandlePtr, SharedSectionHandle.Handle))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                    Instance.TriggerEventMessage($"[+] NtOpenSection: Name=\"{Name}\", FullName=\"{FullName}\", Handle=0x{SharedSectionHandle.Handle:X}, SharedSection.", LogFlags.Syscall);

                return NTSTATUS.STATUS_SUCCESS;
            }

            string ResolvedBackingPath = ResolvedKnownDllBackingPath ?? ResolveKnownDllBackingPath(Instance, AttributesRoot, FullName, Name);
            if (ResolvedBackingPath == null)
                return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

            WindowsFileStream Stream = WindowsFileStream.FromGuestPath(ResolvedBackingPath);
            if (!Stream.ExistsAsFile)
                return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

            ulong Size = (ulong)Stream.Length;
            if (Size == 0 || Size > uint.MaxValue)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            bool IsImage = (AllocationAttributes & SEC_IMAGE) != 0;
            IntPtr Storage = IntPtr.Zero;
            if (!IsImage)
            {
                Storage = Instance._emulator.AllocateSharedStorage(Instance.AlignToPageSize(Size));
                if (Storage == IntPtr.Zero)
                    return NTSTATUS.STATUS_COMMITMENT_LIMIT;

                if (!NtCreateSection.CopyToStorage(Stream, Storage, Size))
                {
                    Instance._emulator.ReleaseSharedStorage(Storage);
                    return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;
                }
            }

            WinHandle Handle = Instance.WinHelper.CreateSectionHandle(FullName, Size, SectionPageProtection, AllocationAttributes, ResolvedBackingPath, 0, DesiredAccess, Storage);
            if (Inherit)
                Instance.WinHelper.HandleManager.SetHandleFlags(Handle.Handle, ObjectHandleFlags.Inherit);

            if (!Instance.WinHelper.WritePointer(SectionHandlePtr, Handle.Handle))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                Instance.TriggerEventMessage($"[+] NtOpenSection: Name=\"{Name}\", FullName=\"{FullName}\", File=\"{ResolvedBackingPath}\", Handle=0x{Handle.Handle:X}, Attributes=0x{AllocationAttributes:X}.", LogFlags.Syscall);

            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static bool IsWindowsSharedSection(string FullName)
        {
            if (string.IsNullOrEmpty(FullName))
                return false;

            if (string.Equals(FullName, "\\Windows\\SharedSection", StringComparison.OrdinalIgnoreCase))
                return true;

            return FullName.EndsWith("\\Windows\\SharedSection", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsKnownDllPath(BinaryEmulator Instance, ulong RootDirectory, string FullName)
        {
            if (RootDirectory == HandleManager.KNOWN_DLLS_DIRECTORY || RootDirectory == HandleManager.KNOWN_DLLS32_DIRECTORY)
                return true;

            if (!string.IsNullOrEmpty(FullName))
            {
                if (FullName.StartsWith("\\KnownDlls\\", StringComparison.OrdinalIgnoreCase))
                    return true;

                if (FullName.StartsWith("\\KnownDlls32\\", StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        private static string ResolveKnownDllBackingPath(BinaryEmulator Instance, ulong RootDirectory, string FullName, string Name)
        {
            bool IsKnownDlls =
                RootDirectory == HandleManager.KNOWN_DLLS_DIRECTORY ||
                FullName.StartsWith("\\KnownDlls\\", StringComparison.OrdinalIgnoreCase);

            bool IsKnownDlls32 =
                RootDirectory == HandleManager.KNOWN_DLLS32_DIRECTORY ||
                FullName.StartsWith("\\KnownDlls32\\", StringComparison.OrdinalIgnoreCase);

            if (!IsKnownDlls && !IsKnownDlls32)
                return null;

            string Leaf = Name;

            int Slash = FullName.LastIndexOf('\\');
            if (Slash >= 0 && Slash + 1 < FullName.Length)
                Leaf = FullName.Substring(Slash + 1);

            if (string.IsNullOrEmpty(Leaf) || !Instance.WinHelper.KnownDlls.Contains(Instance.WinHelper, IsKnownDlls32, Leaf))
                return null;

            string BaseDir = IsKnownDlls32 ? KnownDlls.Wow64Directory : KnownDlls.NativeDirectory;
            return Path.Combine(BaseDir, Leaf);
        }
    }
}
