using System;
using System.Linq;
using System.Text;
using Brovan;
using Brovan.Core;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtMapViewOfSection : IWinSyscall
    {
        private const ulong PageSize = 0x1000;
        private const uint MemReserve = 0x2000;
        internal const uint MemReplacePlaceholder = 0x4000;
        private const uint MemTopDown = 0x100000;
        private const uint MemDifferentImageBaseOk = 0x800000;
        private const uint SecNoChange = 0x400000;
        internal const uint NumaNodeMask = 0x7F;

        // NT: MmMakeSectionAccess.
        private static ReadOnlySpan<byte> SectionAccessByMask => new byte[] { 0x04, 0x04, 0x08, 0x0C, 0x02, 0x04, 0x0A, 0x0C };

        // NT: MmCompatibleProtectionMask.
        private static ReadOnlySpan<byte> CompatibleViewProtection => new byte[] { 0x01, 0x0B, 0x11, 0xBB, 0x0F, 0x0B, 0xFF, 0xBB };

        // NT: MiSectionMapping. Handle access still holds generic rights.
        internal static AccessMask MapSectionAccess(AccessMask Granted)
        {
            if ((Granted & (AccessMask.GenericAll | AccessMask.MaximumAllowed)) != 0)
                return AccessMask.SectionAllAccess;

            if ((Granted & AccessMask.GenericRead) != 0)
                Granted |= AccessMask.SectionMapRead | AccessMask.SectionQuery;

            if ((Granted & AccessMask.GenericWrite) != 0)
                Granted |= AccessMask.SectionMapWrite;

            if ((Granted & AccessMask.GenericExecute) != 0)
                Granted |= AccessMask.SectionMapExecute;

            return Granted;
        }

        internal static NTSTATUS CheckDataViewProtection(uint SectionProtect, uint Win32Protect)
        {
            if ((Win32Protect & WinSysHelper.PageTargetsInvalid) != 0 && (Win32Protect & 0xF0) == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            // KnownDlls sections that Brovan builds have no page protection.
            int SectionMask = WinSysHelper.MakeProtectionMask(SectionProtect & 0xFFF);
            if (SectionMask < 0)
                return NTSTATUS.STATUS_SUCCESS;

            uint Allowed = CompatibleViewProtection[SectionMask & 7] | 0x700u;
            return ((Win32Protect & ~WinSysHelper.PageTargetsInvalid) & ~Allowed) == 0
                ? NTSTATUS.STATUS_SUCCESS
                : NTSTATUS.STATUS_SECTION_PROTECTION;
        }

        // NT: MEM_RESERVE needs a file-backed section, and a view that replaces a placeholder takes nothing else.
        private static NTSTATUS CheckDataViewAllocationType(WinSection Section, uint AllocationType, bool ReplacePlaceholder)
        {
            uint Allowed = ReplacePlaceholder ? MemReserve : MemReserve | MemTopDown | SecNoChange | NumaNodeMask;
            if ((AllocationType & ~Allowed) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if ((AllocationType & MemReserve) != 0 && string.IsNullOrEmpty(Section.Path))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static WinSection FindSharedSection(BinaryEmulator Instance)
        {
            return Instance.WinHelper.WinSections.FirstOrDefault(s => s != null && NtOpenSection.IsWindowsSharedSection(s.Name));
        }

        // NT: BASE_STATIC_SERVER_DATA. WOW64 kernel32 and kernelbase read the 64-bit layout.
        internal static void EnsureSharedSectionInitialized(BinaryEmulator Instance, WinSection Section)
        {
            if (Section.Initialized)
                return;

            ulong Base = Section.BackingAddress;
            Instance._emulator.WriteMemory(Base + 0x8, 0x10UL, 8);

            ulong Descriptor = Base + 0x10;
            ulong BaseStaticServerData = Base + 0x1000;

            Instance._emulator.WriteMemory(Descriptor + 0x0, 0UL, 8);
            Instance._emulator.WriteMemory(Descriptor + 0x8, BaseStaticServerData, 8);

            ulong HeapCursor = Base + 0x2000;

            ulong AllocateShared(ulong Size)
            {
                ulong Address = HeapCursor;
                HeapCursor = BinaryEmulator.AlignUp(Address + Size, 0x10);
                return Address;
            }

            void WriteUnicodeStringAbsolute(ulong UnicodeStringAddress, string Value)
            {
                int Length = Encoding.Unicode.GetByteCount(Value);
                Span<byte> Data = Instance.WinHelper.Shared.GetSpan((uint)Length + 2);
                Encoding.Unicode.GetBytes(Value.AsSpan(), Data);
                Data[Length] = 0;
                Data[Length + 1] = 0;

                ulong Buffer = AllocateShared((ulong)Length + 2);
                Instance._emulator.WriteMemory(Buffer, Data.Slice(0, Length + 2));
                Instance._emulator.WriteMemory(UnicodeStringAddress + 0x0, (ushort)Length, 2);
                Instance._emulator.WriteMemory(UnicodeStringAddress + 0x2, (ushort)(Length + 2), 2);
                Instance._emulator.WriteMemory(UnicodeStringAddress + 0x8, Buffer, 8);
            }

            WriteUnicodeStringAbsolute(BaseStaticServerData + 0x000, WindowsVersionInfo.SystemRoot);
            WriteUnicodeStringAbsolute(BaseStaticServerData + 0x010, WindowsVersionInfo.SystemRoot + "\\system32");
            WriteUnicodeStringAbsolute(BaseStaticServerData + 0x020, WinToken.InteractiveSessionDirectory + "\\BaseNamedObjects");

            // IniFileMapping. kernel32 dereferences it without a null check.
            Instance._emulator.WriteMemory(BaseStaticServerData + 0x170, AllocateShared(0x20), 8);

            // TermsrvClientTimeZoneId. -1 means no RDP client zone.
            Instance._emulator.WriteMemory(BaseStaticServerData + 0x9C8, uint.MaxValue);

            // LUIDDeviceMapsEnabled.
            Instance._emulator.WriteMemory(BaseStaticServerData + 0x9CC, (byte)1, 1);

            WriteUnicodeStringAbsolute(BaseStaticServerData + 0x9D8, WinToken.InteractiveSessionDirectory + "\\AppContainerNamedObjects");

            // csrss view address. kernel32 and kernelbase rebase the pointers in the block by it.
            Instance._emulator.WriteMemory(BaseStaticServerData + 0x9E8, BaseStaticServerData, 8);

            WriteUnicodeStringAbsolute(BaseStaticServerData + 0x9F0, WinToken.InteractiveSessionDirectory + "\\BaseNamedObjects");

            RPC.Ports.BaseSrvNlsUserInfo.Logon(Instance, BaseStaticServerData);
            Section.Initialized = true;
        }

        private static void ApplySharedSectionToPeb(BinaryEmulator Instance, ulong Base)
        {
            if (Instance.WinHelper.PointerSize == 8)
            {
                Instance._emulator.WriteMemory(Instance.PEB + 0x88, Base, 8);
                Instance._emulator.WriteMemory(Instance.PEB + 0x98, Base + 0x10, 8);
                Instance._emulator.WriteMemory(Instance.PEB + 0x380, Base, 8);
                return;
            }

            Instance._emulator.WriteMemory(Instance.PEB + 0x4C, (uint)Base);
            Instance._emulator.WriteMemory(Instance.PEB + 0x54, (uint)(Base + 0x10));
            Instance._emulator.WriteMemory(Instance.PEB + 0x248, Base, 8);
        }

        internal static bool EnsureWindowsSharedSection(BinaryEmulator Instance)
        {
            using RankedLock.Scope AddressHold = Instance.AddressSpace.Hold();
            const ulong SharedSectionSize = 0x10000;

            WinSection Section = FindSharedSection(Instance);

            if (Section == null)
            {
                ulong Allocated = Instance.MapUniqueAddress((uint)SharedSectionSize, MemoryProtection.ReadWrite);
                if (Allocated == 0)
                    return false;

                Section = Instance.WinHelper.GetSectionByHandle((ulong)Instance.WinHelper.CreateSectionHandle("\\Windows\\SharedSection", SharedSectionSize, (uint)Instance.WinHelper.ConvertInternalToWinProtect(MemoryProtection.ReadWrite), 0, null, Allocated, AccessMask.SectionAllAccess).Handle, AccessMask.GiveTemp);
                if (Section == null)
                    return false;
            }

            EnsureSharedSectionInitialized(Instance, Section);
            ApplySharedSectionToPeb(Instance, Section.BackingAddress);

            // The PEB keeps pointers into the shared section for the lifetime of the process, so it counts
            // as a view of its own. a guest that opens and closes the section handle must not free it.
            Section.MappedViewCount++;
            return true;
        }

        public WinSyscallDomain Domain => WinSyscallDomain.Resolved;

        public WinSyscallDomain ResolveDomain(BinaryEmulator Instance) =>
            ResolveMapDomain(Instance, Instance.WinHelper.GetArg(0), Instance.WinHelper.GetArg(1));

        // A data or image view of this process needs only the address space. Anything else takes KernelLock.
        internal static WinSyscallDomain ResolveMapDomain(BinaryEmulator Instance, ulong SectionHandle, ulong ProcessHandle)
        {
            if (Instance.WinHelper.ResolveAddressSpaceCall(ProcessHandle, AccessMask.ProcessVMOperation) != WinSyscallDomain.Self
                || Instance.WinHelper.ReferenceObjectByHandle(SectionHandle, AccessMask.None, out WinSection Section, out AccessMask Granted) != NTSTATUS.STATUS_SUCCESS
                || NtOpenSection.IsWindowsSharedSection(Section.Name))
                return WinSyscallDomain.KernelLock;

            Instance.WinHelper.SetResolvedObject(SectionHandle, Section, Granted);
            return WinSyscallDomain.Self;
        }

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong SectionHandle = Instance.WinHelper.GetArg(0);
            ulong ProcessHandle = Instance.WinHelper.GetArg(1);
            ulong BaseAddressPtr = Instance.WinHelper.GetArg(2);
            ulong SectionOffsetPtr = Instance.WinHelper.GetArg(5);
            ulong ViewSizePtr = Instance.WinHelper.GetArg(6);
            uint AllocationType = (uint)Instance.WinHelper.GetArg(8);
            uint Win32Protect = (uint)Instance.WinHelper.GetArg(9);

            // NT: only NtMapViewOfSectionEx replaces a placeholder.
            if ((AllocationType & MemReplacePlaceholder) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            return MapView(Instance, SectionHandle, ProcessHandle, BaseAddressPtr, SectionOffsetPtr, ViewSizePtr, AllocationType, Win32Protect, 0, 0, false);
        }

        internal static NTSTATUS MapView(BinaryEmulator Instance, ulong SectionHandle, ulong ProcessHandle, ulong BaseAddressPtr, ulong SectionOffsetPtr,
            ulong ViewSizePtr, uint AllocationType, uint Win32Protect, ulong ExtendedParametersPtr, uint ExtendedParameterCount, bool Extended)
        {
            using GeneralHelper.IO.ProbeScope Scope = GeneralHelper.IO.BeginProbeScope();

            // NT checks the protection before either handle.
            int ProtectionMask = WinSysHelper.MakeProtectionMask(Win32Protect & ~WinSysHelper.PageTargetsInvalid);
            if (ProtectionMask < 0)
                return NTSTATUS.STATUS_INVALID_PAGE_PROTECTION;

            NTSTATUS ProcessStatus = Instance.WinHelper.TakeOrResolveProcess(ProcessHandle, AccessMask.ProcessVMOperation, out WinProcess TargetProcess);
            if (ProcessStatus != NTSTATUS.STATUS_SUCCESS)
                return ProcessStatus;

            if (!Instance.WinHelper.IsOwnProcess(TargetProcess))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (BaseAddressPtr == 0 || ViewSizePtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.IsRegionMapped(BaseAddressPtr, (uint)Instance.WinHelper.PointerSize) || !Instance.IsRegionMapped(ViewSizePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS SectionStatus = Instance.WinHelper.TakeOrReference(SectionHandle, AccessMask.None, out WinSection Section, out AccessMask Granted);
            if (SectionStatus != NTSTATUS.STATUS_SUCCESS)
                return SectionStatus;

            AccessMask RequiredAccess = (AccessMask)SectionAccessByMask[ProtectionMask & 7];
            if ((MapSectionAccess(Granted) & RequiredAccess) != RequiredAccess)
                return NTSTATUS.STATUS_ACCESS_DENIED;

            if (NtOpenSection.IsWindowsSharedSection(Section.Name))
            {
                ulong Base = Section.BackingAddress;
                ulong Size = Section.Size;

                EnsureSharedSectionInitialized(Instance, Section);
                ApplySharedSectionToPeb(Instance, Base);

                Instance.WinHelper.WritePointer(BaseAddressPtr, Base);
                Instance.WinHelper.WritePointer(ViewSizePtr, Size);
                using (Instance.AddressSpace.Hold())
                {
                    Section.MappedViewCount++;
                    Section.BackingViewCount++;
                }

                if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                    Instance.TriggerEventMessage($"[+] NtMapViewOfSection: SharedSection Base=0x{Base:X}, Size=0x{Size:X}", LogFlags.Syscall);

                return NTSTATUS.STATUS_SUCCESS;
            }

            ulong RequestedBase = Instance.WinHelper.ReadPointer(BaseAddressPtr);
            ulong RequestedSize = Instance.WinHelper.ReadPointer(ViewSizePtr);

            ulong SectionOffset = 0;
            if (SectionOffsetPtr != 0)
            {
                if (!Instance.IsRegionMapped(SectionOffsetPtr, 8))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                SectionOffset = Instance._emulator.ReadMemoryULong(SectionOffsetPtr);
            }

            NtAllocateVirtualMemory.AddressRequirements Window = NtAllocateVirtualMemory.AddressRequirements.None;
            bool ReplacePlaceholder = false;
            if (Extended)
            {
                NTSTATUS PlacementStatus = NtMapViewOfSectionEx.ReadPlacement(Instance, ExtendedParametersPtr, ExtendedParameterCount, AllocationType,
                    RequestedBase, RequestedSize, out Window, out ReplacePlaceholder);
                if (PlacementStatus != NTSTATUS.STATUS_SUCCESS)
                    return PlacementStatus;

                AllocationType &= ~MemReplacePlaceholder;
            }

            ulong ReturnedBase = 0;
            ulong ReturnedSize = 0;

            if (Section.IsImage)
            {
                // NT: a placeholder takes only a data view.
                if (ReplacePlaceholder)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                // The image loader picks its own base and takes no address window.
                if (Window.Limited)
                    return NTSTATUS.STATUS_NOT_SUPPORTED;

                if ((Win32Protect & WinSysHelper.PageTargetsInvalid) != 0)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                string GuestPath;
                ulong SectionImageBase;
                ulong ImageSectionId;
                string CanonicalPath;
                string? SectionHostPath;
                using (Instance.AddressSpace.Hold())
                {
                    if (Section.Released)
                        return NTSTATUS.STATUS_INVALID_HANDLE;

                    if (SectionOffset > Section.Size)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    GuestPath = Section.Path;
                    SectionImageBase = Section.ImageBase;
                    ImageSectionId = Section.ImageSectionId;
                    CanonicalPath = Section.MappedImageCanonicalPath ?? string.Empty;
                    SectionHostPath = Section.ImageHostPath;
                }

                if (string.IsNullOrEmpty(GuestPath) || string.IsNullOrEmpty(SectionHostPath))
                    return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

                BinaryFile Image = null;
                try
                {
                    try
                    {
                        Image = Instance.LoadBinary(SectionHostPath);
                    }
                    catch (System.IO.FileNotFoundException)
                    {
                        return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;
                    }

                    if (Image.FileFormat != BinaryFormat.PE)
                        return NTSTATUS.STATUS_INVALID_IMAGE_FORMAT;

                    // NT maps an image built for another machine and reports it in the status. Only the
                    // loader refuses the mismatch. A WOW64 process has two machines.
                    bool WideImageInWow64 = Instance.IsX86Guest && Image.Architecture == BinaryArchitecture.x64;
                    bool MachineMismatch = Image.Architecture != Instance._binary.Architecture && !WideImageInWow64 && BinaryEmulator.ContainsCode(Image);

                    ulong ImageSize = BinaryEmulator.GetPeImageSize(Image);
                    using (Instance.AddressSpace.Hold())
                        Section.Size = ImageSize;
                    if (RequestedBase != 0 && Instance.IsRegionInUse(RequestedBase, ImageSize))
                        return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

                    // NT relocates an ASLR image once per section, and all views share it. Other images keep their preferred base.
                    // The base of a 64-bit image is above 4 GB, where no view of a WOW64 process is.
                    bool Relocatable = !Image.PE.ILOnly && !WideImageInWow64 && BinaryEmulator.IsDynamicallyRelocatable(Image);
                    ulong SectionBase = SectionImageBase != 0 ? SectionImageBase : Relocatable ? 0 : Image.PE.ImageBase;

                    WinModule Module = Instance.LoadWinLibrary(Image, false, GuestPath, false, RequestedBase, ImageBase: SectionBase,
                        ImageSectionId: ImageSectionId, CanonicalPath: CanonicalPath);
                    Image = null;

                    if (Module == null)
                        return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

                    ReturnedBase = Module.MappedBase;
                    ReturnedSize = Module.SizeOfImage;
                    if (Module.KeepsLinkedBase && SectionBase == 0)
                        SectionBase = Module.OriginalBase;

                    // Two first maps of one section can both find no base. The one that sets it first is at base.
                    ulong ViewImageBase;
                    using (Instance.AddressSpace.Hold())
                    {
                        if (Section.ImageBase == 0)
                            Section.ImageBase = SectionBase != 0 ? SectionBase : ReturnedBase;
                        ViewImageBase = Section.ImageBase;
                    }

                    if (RequestedSize != 0 && RequestedSize < ReturnedSize)
                        ReturnedSize = BinaryEmulator.AlignUp(RequestedSize, PageSize);

                    if (!Instance.WinHelper.WritePointer(BaseAddressPtr, ReturnedBase))
                        return NTSTATUS.STATUS_ACCESS_VIOLATION;

                    if (!Instance.WinHelper.WritePointer(ViewSizePtr, ReturnedSize))
                        return NTSTATUS.STATUS_ACCESS_VIOLATION;

                    NTSTATUS Status = MachineMismatch ? NTSTATUS.STATUS_IMAGE_MACHINE_TYPE_MISMATCH
                        : WideImageInWow64 && (AllocationType & MemDifferentImageBaseOk) != 0 ? NTSTATUS.STATUS_IMAGE_AT_DIFFERENT_BASE
                        : ReturnedBase != ViewImageBase ? NTSTATUS.STATUS_IMAGE_NOT_AT_BASE
                        : NTSTATUS.STATUS_SUCCESS;

                    if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                        Instance.TriggerEventMessage(
                        $"[+] NtMapViewOfSection: Section=0x{SectionHandle:X}, Base=0x{ReturnedBase:X}, Size=0x{ReturnedSize:X}, Image=1, ImageSectionId=0x{ImageSectionId:X}, Prot=0x{Win32Protect:X}, Status={Status}.",
                        LogFlags.Syscall);

                    return Status;
                }
                finally
                {
                    Image?.Dispose();
                }
            }

            // NT refuses a view that the address space cannot hold before it looks at the section.
            ulong UserEnd = Instance.UserAddressEnd;
            if (RequestedBase == 0 && RequestedSize > UserEnd)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            // NT: a view that replaces a placeholder may start on any page.
            ulong Granularity = ReplacePlaceholder ? PageSize : WinSysHelper.AllocationGranularity;
            if ((SectionOffset & (Granularity - 1)) != 0 || (RequestedBase & (Granularity - 1)) != 0)
                return NTSTATUS.STATUS_MAPPED_ALIGNMENT;

            NTSTATUS TypeStatus = CheckDataViewAllocationType(Section, AllocationType, ReplacePlaceholder);
            if (TypeStatus != NTSTATUS.STATUS_SUCCESS)
                return TypeStatus;

            NTSTATUS ProtectStatus = CheckDataViewProtection(Section.Protection, Win32Protect);
            if (ProtectStatus != NTSTATUS.STATUS_SUCCESS)
                return ProtectStatus;

            Win32Protect &= ~WinSysHelper.PageTargetsInvalid;

            ulong SectionEnd = BinaryEmulator.AlignUp(Section.Size, PageSize);
            if (SectionOffset >= Section.Size || RequestedSize > SectionEnd - SectionOffset)
                return NTSTATUS.STATUS_INVALID_VIEW_SIZE;

            if (ReplacePlaceholder && (RequestedBase == 0 || RequestedSize == 0))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ReturnedSize = RequestedSize != 0 ? BinaryEmulator.AlignUp(RequestedSize, PageSize) : SectionEnd - SectionOffset;
            if (ReturnedSize > UserEnd)
                return NTSTATUS.STATUS_NO_MEMORY;

            if (RequestedBase != 0 && RequestedBase >= UserEnd)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (RequestedBase != 0 && ReturnedSize > UserEnd - RequestedBase)
                return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

            if (!SectionFill.EnsureFilled(Instance, Section, SectionOffset, ReturnedSize, out NTSTATUS FillStatus))
                return FillStatus;

            using RankedLock.Scope AddressHold = Instance.AddressSpace.Hold();
            if ((AllocationType & MemTopDown) != 0 && RequestedBase == 0)
            {
                ulong Lowest = Window.Lowest != 0 ? Window.Lowest : NtAllocateVirtualMemory.LowSearchStart;
                ulong End = Window.Limited ? Math.Min(Window.Highest + 1, UserEnd) : UserEnd;
                if (!Instance.TryFindHighestFreeBaseAddress(ReturnedSize, WinSysHelper.AllocationGranularity, Lowest, End, out RequestedBase))
                    return NTSTATUS.STATUS_NO_MEMORY;
            }
            else if (Window.Limited)
            {
                ulong Lowest = Window.Lowest != 0 ? Window.Lowest : NtAllocateVirtualMemory.LowSearchStart;
                // HighestEndingAddress is inclusive, the search end is not.
                if (!TryFindViewBase(Instance, SectionOffset, ReturnedSize, Lowest, Window.Highest + 1, out RequestedBase) || RequestedBase + ReturnedSize - 1 > Window.Highest)
                    return NTSTATUS.STATUS_NO_MEMORY;
            }

            if (ReplacePlaceholder)
            {
                if (!Instance.TryFindMemoryRegionByBase(RequestedBase, out _, out MemoryRegion Placeholder) || !Placeholder.IsPlaceholder || Placeholder.Size != ReturnedSize)
                    return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

                Instance.SplitPlaceholder(RequestedBase, RequestedBase + ReturnedSize, true);
            }

            NTSTATUS MapStatus = MapDataView(Instance, Section, SectionOffset, ReturnedSize, RequestedBase, Win32Protect, out ReturnedBase, ReplacePlaceholder);
            if (MapStatus != NTSTATUS.STATUS_SUCCESS)
            {
                if (ReplacePlaceholder && !Instance.ReservePlaceholder(RequestedBase, ReturnedSize))
                    Utils.LogError($"[NtMapViewOfSectionEx] Placeholder at 0x{RequestedBase:X} size 0x{ReturnedSize:X} lost after a failed map.");

                return MapStatus;
            }

            if (!Instance.WinHelper.WritePointer(BaseAddressPtr, ReturnedBase))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Instance.WinHelper.WritePointer(ViewSizePtr, ReturnedSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                Instance.TriggerEventMessage($"[+] NtMapViewOfSection: Section=0x{SectionHandle:X}, Base=0x{ReturnedBase:X}, Size=0x{ReturnedSize:X}, Image={Section.IsImage}, Prot=0x{Win32Protect:X}", LogFlags.Syscall);

            return NTSTATUS.STATUS_SUCCESS;
        }

        // A view congruent to its section offset modulo 2 MiB can use 2 MiB host pages.
        private static bool TryFindViewBase(BinaryEmulator Instance, ulong SectionOffset, ulong ViewSize, ulong Lowest, ulong Highest, out ulong ViewBase)
        {
            const ulong LargePage = 0x200000;

            if (ViewSize >= LargePage)
            {
                ulong Skew = SectionOffset & (LargePage - 1);
                if (Instance.TryFindFreeBaseAddress(ViewSize + Skew, LargePage, Lowest, Highest, out ulong LargeBase))
                {
                    ViewBase = LargeBase + Skew;
                    return true;
                }
            }

            return Instance.TryFindFreeBaseAddress(ViewSize, WinSysHelper.AllocationGranularity, Lowest, Highest, out ViewBase);
        }

        // The caller aligns and bounds SectionOffset and ViewSize.
        internal static NTSTATUS MapDataView(BinaryEmulator Instance, WinSection Section, ulong SectionOffset, ulong ViewSize, ulong RequestedBase, uint Win32Protect,
            out ulong ViewBase, bool FromPlaceholder = false)
        {
            using RankedLock.Scope AddressHold = Instance.AddressSpace.Hold();
            ViewBase = RequestedBase;
            if (Section.Released)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Section.Fill != null && !Section.Fill.IsFilled(SectionOffset, ViewSize))
            {
                Utils.LogError($"[NtMapViewOfSection] A view of \"{Section.Path}\" at 0x{SectionOffset:X} was mapped before its file was read.");
                return NTSTATUS.STATUS_INTERNAL_ERROR;
            }

            if (ViewBase == 0 && !TryFindViewBase(Instance, SectionOffset, ViewSize, Instance.BaseAddress, Instance.MaxAddress, out ViewBase))
                return NTSTATUS.STATUS_NO_MEMORY;

            uint AllocationProtect = Win32Protect != 0 ? Win32Protect : Section.Protection;
            ulong ExistingStorage = Section.Storage == IntPtr.Zero ? Section.FindViewStorage(SectionOffset, ViewSize, out _) : 0;

            if (Section.Storage == IntPtr.Zero && ExistingStorage == 0)
            {
                // SEC_RESERVE: the view is a reservation that NtAllocateVirtualMemory commits into.
                if (!Instance.ReserveMemory(ViewBase, ViewSize, AllocationProtect))
                    return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

                if (!Instance.WinHelper.ShowCommittedPages(Section, ViewBase, SectionOffset, ViewSize))
                {
                    Instance.ReleaseMemory(ViewBase);
                    return NTSTATUS.STATUS_NO_MEMORY;
                }

                // Only a view that spans the whole section may stand in as the section's backing range.
                // latching a partial one makes every address above it look like part of this section.
                if (Section.BackingAddress == 0 && SectionOffset == 0 && ViewSize >= Section.Size)
                    Section.BackingAddress = ViewBase;

                Section.AddView(SectionOffset, ViewBase, ViewSize, FromPlaceholder);
            }
            else
            {
                if (Instance.IsRegionMapped(ViewBase, ViewSize))
                    return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

                IntPtr PrivateStorage = IntPtr.Zero;
                if (Section.File != null && WinSysHelper.IsCopyOnWrite(AllocationProtect))
                {
                    PrivateStorage = Instance.WinHelper.CreatePrivateStorage(Section, SectionOffset, ViewSize, WholeView: true);
                    if (PrivateStorage == IntPtr.Zero)
                        return NTSTATUS.STATUS_COMMITMENT_LIMIT;
                }

                MemoryProtection ViewProtection = Instance.WinHelper.ConvertWinProtectToInternal(Win32Protect);
                IntPtr HostPages = PrivateStorage != IntPtr.Zero ? PrivateStorage : Section.Storage + (nint)SectionOffset;
                bool Mapped = Section.Storage != IntPtr.Zero
                    ? Instance.MapSharedMemoryRegion(ViewBase, ViewSize, ViewProtection, HostPages, AllocationProtect, ViewBase)
                    : Instance.MapSharedMemoryRange(ViewBase, ExistingStorage, ViewSize, ViewProtection, AllocationProtect);
                if (!Mapped)
                {
                    if (PrivateStorage != IntPtr.Zero)
                        Instance._emulator.ReleaseSharedStorage(PrivateStorage);
                    return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;
                }

                Section.AddView(SectionOffset, ViewBase, ViewSize, FromPlaceholder, PrivateStorage);
            }

            Instance.WinHelper.TrackSectionRange(ViewBase, ViewSize, WinSysHelper.SectionRangeKind.View, Section);
            Section.MappedViewCount++;
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}