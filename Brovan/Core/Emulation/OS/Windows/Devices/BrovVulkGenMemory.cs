using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using Brovan.Core.Helpers;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal static unsafe class BrovVulkGenMemory
    {
        private const int VkErrorMemoryMapFailed = -5;
        private const int VkErrorInitializationFailed = -3;
        private const int VkStructureTypeMappedMemoryRange = 6;
        private const ulong VkWholeSize = ulong.MaxValue;
        private const ulong MaxMapBytes = 1UL << 30;
        internal const ulong PageMask = 0xFFF;
        private const uint MaxRanges = 4096;
        private const int RangeStride = 40;
        private const int CopyChunk = 1 << 20;

        private const int StImportMemoryHostPointerInfo = 1000178000;
        private const int StMemoryHostPointerProperties = 1000178001;
        private const int StExternalMemoryHostProperties = 1000178002;
        private const int StPhysicalDeviceProperties2 = 1000059001;
        private const uint HandleTypeHostAllocation = 0x80;

        private const string ExternalMemoryWin32Name = ExternalMemoryWin32.GuestExtension;
        private const uint HandleTypeOpaqueWin32 = ExternalHandles.OpaqueWin32;
        private const uint HandleTypeOpaqueWin32Kmt = ExternalHandles.OpaqueWin32Kmt;

        // DXGI_SHARED_RESOURCE_READ | DXGI_SHARED_RESOURCE_WRITE
        private const uint SharedResourceReadWrite = 0x80000001;

        private static readonly int ExportHandleTypes = BrovVulkLayout.MemberOffset["VkExportMemoryAllocateInfo.handleTypes"];
        private static readonly int ImportHandleType = BrovVulkLayout.MemberOffset["VkImportMemoryWin32HandleInfoKHR.handleType"];
        private static readonly int AllocationFlags = BrovVulkLayout.MemberOffset["VkMemoryAllocateFlagsInfo.flags"];
        private static readonly int ImportHandle = BrovVulkLayout.MemberOffset["VkImportMemoryWin32HandleInfoKHR.handle"];
        private static readonly int ImportName = BrovVulkLayout.MemberOffset["VkImportMemoryWin32HandleInfoKHR.name"];
        private static readonly int GetHandleMemory = BrovVulkLayout.MemberOffset["VkMemoryGetWin32HandleInfoKHR.memory"];
        private static readonly int GetHandleType = BrovVulkLayout.MemberOffset["VkMemoryGetWin32HandleInfoKHR.handleType"];

        private static readonly IntPtr ExternalMemoryHostExtName = Marshal.StringToHGlobalAnsi("VK_EXT_external_memory_host");
        private static readonly bool OptimizeUploads =
            !string.Equals(Environment.GetEnvironmentVariable("BROVVULK_NO_UPLOAD_ONLY"), "1", StringComparison.Ordinal);

        private static readonly HashSet<string> AdvertisedInstanceExtensions = ExtensionNames(BrovVulkExtensions.Instance);
        private static readonly HashSet<string> AdvertisedDeviceExtensions = ExtensionNames(BrovVulkExtensions.Device);

        private static HashSet<string> ExtensionNames((string Name, uint Version)[] extensions)
        {
            HashSet<string> names = new HashSet<string>(StringComparer.Ordinal);
            foreach ((string Name, uint Version) e in extensions)
                names.Add(e.Name);
            return names;
        }

        internal static void RestrictInstanceCreateInfo(GenState st, IntPtr ci) => RestrictToAdvertised(st, ci, "VkInstanceCreateInfo", AdvertisedInstanceExtensions, IntPtr.Zero);

        // Unchecked extensions can expose host pointers, and layers can load host code.
        private static void RestrictToAdvertised(GenState st, IntPtr ci, string createInfoType, HashSet<string> advertised, IntPtr physicalDevice)
        {
            if (ci == IntPtr.Zero)
                return;

            *(uint*)(ci + BrovVulkLayout.MemberOffset[createInfoType + ".enabledLayerCount"]) = 0;
            *(IntPtr*)(ci + BrovVulkLayout.MemberOffset[createInfoType + ".ppEnabledLayerNames"]) = IntPtr.Zero;

            uint* count = (uint*)(ci + BrovVulkLayout.MemberOffset[createInfoType + ".enabledExtensionCount"]);
            IntPtr* names = (IntPtr*)(ci + BrovVulkLayout.MemberOffset[createInfoType + ".ppEnabledExtensionNames"]);
            uint kept = 0;
            IntPtr keptNames = IntPtr.Zero;
            if (*names != IntPtr.Zero && *count != 0)
            {
                keptNames = st.Alloc(BrovVulkGenStruct.CheckedBytes(*count, 8));
                for (uint k = 0; k < *count; k++)
                {
                    IntPtr name = *(IntPtr*)(*names + (int)(k * 8));
                    string? text = name == IntPtr.Zero ? null : Marshal.PtrToStringAnsi(name);
                    if (text != null && advertised.Contains(text) && (physicalDevice == IntPtr.Zero || !VulkanStandIns.WithholdsExtension(physicalDevice, text)))
                        *(IntPtr*)(keptNames + (int)(kept++ * 8)) = name;
                }
            }

            *count = kept;
            *names = kept != 0 ? keptNames : IntPtr.Zero;
        }

        internal static int CreateDevice(GenReader r, GenBuf w, GenState st, IGuestMemory inst, int createInfoSid)
        {
            uint pdId = r.ReadU32();
            IntPtr pd = st.Lookup(pdId, "VkPhysicalDevice");
            uint hasCi = r.ReadU32();
            if (hasCi == 0)
                return VkErrorInitializationFailed;
            IntPtr ci = BrovVulkGenStruct.Rebuild(createInfoSid, r, st);
            if (!st.HasHostIds(1))
                return BrovVulkConstants.VK_ERROR_OUT_OF_HOST_MEMORY;

            RestrictToAdvertised(st, ci, "VkDeviceCreateInfo", AdvertisedDeviceExtensions, pd);

            bool win32Memory = EnablesExtension(ci, ExternalMemoryWin32Name);
            foreach (string extension in BrovVulkGenDispatch.GuestTouchingExtensions)
            {
                if (EnablesExtension(ci, extension))
                    st.KeepReplayOnGuestThread();
            }
            int standIns = VulkanStandIns.StripDeviceFeatures(st, pd, ci);
            // Generated commands run the bound pipeline with no draw this layer could leave out.
            bool cacheControl = st.BackgroundCompile && !EnablesExtension(ci, "VK_NV_device_generated_commands")
                && VulkanStandIns.EnablePipelineCacheControl(st, pd, ci);

            bool importCapable = DeviceSupportsHostImport(pd, st);
            if (importCapable)
                VulkanStandIns.EnsureExtension(st, ci, ExternalMemoryHostExtName, "VK_EXT_external_memory_host");

            uint extensionsBefore = *(uint*)(ci + VulkanStandIns.DeviceCreateInfoExtensionCount);
            IntPtr namesBefore = *(IntPtr*)(ci + VulkanStandIns.DeviceCreateInfoExtensionNames);
            bool viewableMemory = WindowViewableMemory.Wanted(inst, pd);
            if (viewableMemory)
                WindowViewableMemory.Enable(st, ci);

            IntPtr device = IntPtr.Zero;
            int rr = (int)BrovVulkApi.vkCreateDevice(pd, ci, IntPtr.Zero, (IntPtr)(&device));
            if (viewableMemory && rr == BrovVulkConstants.VK_ERROR_EXTENSION_NOT_PRESENT)
            {
                viewableMemory = false;
                *(uint*)(ci + VulkanStandIns.DeviceCreateInfoExtensionCount) = extensionsBefore;
                *(IntPtr*)(ci + VulkanStandIns.DeviceCreateInfoExtensionNames) = namesBefore;
                device = IntPtr.Zero;
                rr = (int)BrovVulkApi.vkCreateDevice(pd, ci, IntPtr.Zero, (IntPtr)(&device));
                if (rr >= 0)
                    WindowViewableMemory.Refuse(pd);
            }
            if (rr >= 0 && device == IntPtr.Zero)
                rr = VkErrorInitializationFailed;
            if (rr < 0)
                return rr;

            if ((standIns & VulkanStandIns.HostCpuDeviceBit) != 0)
            {
                int timelines = st.Retire.AddDevice(device, ci);
                if (timelines < 0)
                {
                    BrovVulkApi.vkDestroyDevice(device, IntPtr.Zero);
                    return timelines;
                }
            }

            st.Wsi.NoteDevice(device, ci);
            st.SetDevicePhysical(device, pd);
            st.SetDeviceStandIns(device, standIns);
            st.SetPipelineCacheControl(device, cacheControl);
            if (win32Memory)
                st.EnableWin32Memory(device, ExternalMemoryWin32.LoadDevice(device));

            if (importCapable)
            {
                IntPtr name = Marshal.StringToHGlobalAnsi("vkGetMemoryHostPointerPropertiesEXT");
                IntPtr fn = BrovVulkApi.vkGetDeviceProcAddr(device, name);
                Marshal.FreeHGlobal(name);
                ulong alignment = QueryImportAlignment(pd, out uint apiVersion);
                if (fn != IntPtr.Zero && alignment != 0 && (alignment & (alignment - 1)) == 0)
                {
                    st.SetDeviceImport(device, new GenState.DeviceImport(fn, alignment));
                    ImportStats.Record(ImportOutcome.DeviceImportReady, alignment);
                }
                else if (fn == IntPtr.Zero)
                    ImportStats.Record(ImportOutcome.DeviceProcAddrMissing, alignment);
                else
                    ImportStats.Record(ImportOutcome.DeviceAlignmentUnusable, apiVersion);
            }
            else
            {
                ImportStats.Record(ImportOutcome.DeviceExtensionAbsent, 0);
            }

            if (viewableMemory)
                WindowViewableMemory.Prepare(st, pd, device, ci);
            PersistentPipelineCache.CreateForDevice(st, pd, device);

            w.WriteU32(st.Register(device, "VkDevice", pdId));
            return rr;
        }

        private static bool DeviceSupportsHostImport(IntPtr pd, GenState st)
        {
            uint count = 0;
            if ((int)BrovVulkApi.vkEnumerateDeviceExtensionProperties(pd, IntPtr.Zero, (IntPtr)(&count), IntPtr.Zero) < 0 || count == 0 || count > 4096)
                return false;
            IntPtr props = st.Alloc(BrovVulkGenStruct.CheckedBytes(count, 260));
            if ((int)BrovVulkApi.vkEnumerateDeviceExtensionProperties(pd, IntPtr.Zero, (IntPtr)(&count), props) < 0)
                return false;
            for (uint k = 0; k < count; k++)
            {
                byte* name = (byte*)props + k * 260;
                if (AnsiEquals(name, "VK_EXT_external_memory_host"))
                    return true;
            }
            return false;
        }

        internal static bool EnablesExtension(IntPtr createInfo, string name)
        {
            uint count = *(uint*)(createInfo + VulkanStandIns.DeviceCreateInfoExtensionCount);
            IntPtr names = *(IntPtr*)(createInfo + VulkanStandIns.DeviceCreateInfoExtensionNames);
            for (uint k = 0; names != IntPtr.Zero && k < count; k++)
            {
                byte* entry = *(byte**)(names + (int)(k * 8));
                if (entry != null && AnsiEquals(entry, name))
                    return true;
            }
            return false;
        }

        private static bool AnsiEquals(byte* p, string s)
        {
            int i = 0;
            for (; i < s.Length; i++)
                if (p[i] != (byte)s[i])
                    return false;
            return p[i] == 0;
        }

        private static ulong QueryImportAlignment(IntPtr pd) => QueryImportAlignment(pd, out _);

        private static ulong QueryImportAlignment(IntPtr pd, out uint apiVersion)
        {
            byte* ext = stackalloc byte[24];
            new Span<byte>(ext, 24).Clear();
            *(int*)ext = StExternalMemoryHostProperties;
            byte* props2 = stackalloc byte[848];
            new Span<byte>(props2, 848).Clear();
            *(int*)props2 = StPhysicalDeviceProperties2;
            *(void**)(props2 + 8) = ext;
            BrovVulkApi.vkGetPhysicalDeviceProperties2(pd, (IntPtr)props2);
            apiVersion = *(uint*)(props2 + 16);
            return *(ulong*)(ext + 16);
        }

        internal static int AllocateMemory(GenReader r, GenBuf w, GenState st, IGuestMemory inst, int allocInfoSid)
        {
            uint deviceId = r.ReadU32();
            IntPtr device = st.Lookup(deviceId, "VkDevice");
            uint hasInfo = r.ReadU32();
            if (hasInfo == 0)
                return VkErrorInitializationFailed;
            IntPtr ai = BrovVulkGenStruct.Rebuild(allocInfoSid, r, st);
            ulong bounceVa = r.ReadU64();
            ulong bounceSize = r.ReadU64();
            // The import path rewrites allocationSize, so the guest's own size is taken first.
            ulong requested = *(ulong*)(ai + 16);
            uint memoryTypeIndex = *(uint*)(ai + 24);
            st.CheckMemoryType(device, memoryTypeIndex);
            if (!st.HasHostIds(1))
                return BrovVulkConstants.VK_ERROR_OUT_OF_HOST_MEMORY;

            int translated = TranslateExternalMemory(st, inst, device, ai, requested, memoryTypeIndex, out bool external, out uint exportTypes,
                out SafeHandle? shared, out SafeFileHandle? importedFd, out object? shareHold, out uint shareHandle);
            if (translated < 0)
                return translated;

            uint imported = 0;
            bool typeRefused = false;
            IntPtr memory = IntPtr.Zero;
            IntPtr pin = IntPtr.Zero;
            int rr = -1;

            if (bounceVa == 0 || bounceSize == 0)
            {
                ImportStats.Record(ImportOutcome.NoGuestBounce, 0);
            }
            else if (external)
            {
                ImportStats.Record(ImportOutcome.ExternalMemory, requested);
            }
            else if (!st.TryGetDeviceImport(device, out GenState.DeviceImport di) || !di.HostPointers)
            {
                ImportStats.Record(ImportOutcome.DeviceLacksHostImport, bounceSize);
            }
            else
            {
                ulong size = *(ulong*)(ai + 16);
                ulong aligned = (size + di.Alignment - 1) & ~(di.Alignment - 1);
                IntPtr host = aligned != 0 && aligned <= bounceSize ? inst.GetHostPointer(bounceVa, aligned) : IntPtr.Zero;

                if (aligned == 0 || aligned > bounceSize)
                    ImportStats.Record(ImportOutcome.BounceTooSmall, size);
                else if (host == IntPtr.Zero)
                    ImportStats.Record(ImportOutcome.GuestRangeNotResolvable, size);
                else if (((ulong)host & (di.Alignment - 1)) != 0)
                    ImportStats.Record(ImportOutcome.HostPointerMisaligned, size);
                else if (!ImportTypeBitsAllow(device, di, host, memoryTypeIndex))
                {
                    typeRefused = true;
                    ImportStats.Record(ImportOutcome.MemoryTypeNotImportable, size);
                }
                else if ((pin = inst.PinBacking(host, aligned)) == IntPtr.Zero)
                    ImportStats.Record(ImportOutcome.BackingNotPinnable, size);
                else
                {
                    byte* import = stackalloc byte[32];
                    new Span<byte>(import, 32).Clear();
                    *(int*)import = StImportMemoryHostPointerInfo;
                    *(void**)(import + 8) = *(void**)(ai + 8);
                    *(uint*)(import + 16) = HandleTypeHostAllocation;
                    *(void**)(import + 24) = (void*)host;
                    void* savedNext = *(void**)(ai + 8);
                    *(void**)(ai + 8) = import;
                    *(ulong*)(ai + 16) = aligned;
                    rr = (int)BrovVulkApi.vkAllocateMemory(device, ai, IntPtr.Zero, (IntPtr)(&memory));
                    if (rr >= 0 && memory != IntPtr.Zero)
                    {
                        imported = 1;
                        ImportStats.Record(ImportOutcome.Imported, size);
                    }
                    else
                    {
                        *(void**)(ai + 8) = savedNext;
                        *(ulong*)(ai + 16) = size;
                        memory = IntPtr.Zero;
                        rr = -1;
                        inst.UnpinBacking(pin);
                        pin = IntPtr.Zero;
                        ImportStats.Record(ImportOutcome.DriverRejectedImport, size);
                    }
                }
            }

            IntPtr viewableStorage = IntPtr.Zero;
            uint viewableHostType = 0;
            if (imported == 0 && !external && bounceVa != 0 && requested <= MaxMapBytes && bounceSize == ((requested + PageMask) & ~PageMask)
                && st.TryGetViewableDevice(device, out _)
                && PlainAllocationChain(*(IntPtr*)(ai + VkOffsets.NodePNext), out bool dedicated) && !dedicated
                && WindowViewableMemory.TryAllocate(st, inst, device, ai, memoryTypeIndex, bounceSize, out memory, out viewableStorage, out viewableHostType))
                rr = BrovVulkConstants.VK_SUCCESS;

            if (imported == 0 && viewableStorage == IntPtr.Zero)
            {
                bool referenced = false;
                try
                {
                    shared?.DangerousAddRef(ref referenced);
                    rr = (int)BrovVulkApi.vkAllocateMemory(device, ai, IntPtr.Zero, (IntPtr)(&memory));
                }
                finally
                {
                    if (referenced)
                        shared!.DangerousRelease();
                }

                // Vulkan takes ownership of the fd on successful import.
                if (rr >= 0)
                    importedFd?.SetHandleAsInvalid();
                importedFd?.Dispose();

                if (rr >= 0 && memory == IntPtr.Zero)
                    rr = VkErrorInitializationFailed;
            }
            if (rr < 0)
            {
                if (shareHold != null)
                    inst.ReleaseGpuShare(shareHold);
                return rr;
            }

            uint id = st.Register(memory, "VkDeviceMemory", deviceId);
            IntPtr next = *(IntPtr*)(ai + VkOffsets.NodePNext);
            bool plain = PlainAllocationChain(next, out _);
            st.SetMemory(device, id, requested, memoryTypeIndex, !external && imported == 0 && plain, OptimizeUploads && plain);
            if (typeRefused && viewableStorage == IntPtr.Zero)
                st.NoteCoherentImportRefused(id);
            if (ImportStats.Enabled && imported == 0 && viewableStorage == IntPtr.Zero && st.IsCoherentMemory(id))
                ImportStats.RecordChain(next, AllocationFlags);
            if (exportTypes != 0)
                st.SetExport(id, new ExportedMemory(st, device, exportTypes, requested, memoryTypeIndex));
            // NT: memory opened from a share keeps the share alive.
            if (shareHold != null)
                st.KeepGpuShare(id, inst, shareHold, shareHandle);
            if (viewableStorage != IntPtr.Zero)
                st.KeepViewableStorage(id, inst, viewableStorage, bounceSize, viewableHostType);
            if (imported != 0)
            {
                st.MarkImported(id, inst, pin);
                st.Retire.NoteImport(id, device);
            }
            w.WriteU32(id);
            return rr;
        }

        private static int TranslateExternalMemory(GenState st, IGuestMemory inst, IntPtr device, IntPtr allocateInfo, ulong size, uint memoryTypeIndex,
            out bool external, out uint exportTypes, out SafeHandle? shared, out SafeFileHandle? importedFd, out object? shareHold, out uint shareHandle)
        {
            external = false;
            exportTypes = 0;
            shared = null;
            importedFd = null;
            shareHold = null;
            shareHandle = 0;
            IntPtr import = IntPtr.Zero;
            for (IntPtr node = *(IntPtr*)(allocateInfo + VkOffsets.NodePNext); node != IntPtr.Zero; node = *(IntPtr*)(node + VkOffsets.NodePNext))
            {
                int sType = *(int*)node;
                if (sType == BrovVulkConstants.VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO)
                {
                    uint types = *(uint*)(node + ExportHandleTypes);
                    exportTypes |= types;
                    *(uint*)(node + ExportHandleTypes) = ExternalHandles.ToHost(types);
                    external = true;
                    continue;
                }

                if (sType != BrovVulkConstants.VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR)
                    continue;

                if (import != IntPtr.Zero || !st.HasWin32Memory(device) || *(IntPtr*)(node + ImportName) != IntPtr.Zero)
                    return BrovVulkConstants.VK_ERROR_INVALID_EXTERNAL_HANDLE;
                import = node;
            }

            if (import == IntPtr.Zero)
                return BrovVulkConstants.VK_SUCCESS;

            uint type = *(uint*)(import + ImportHandleType);
            if (type != HandleTypeOpaqueWin32 && type != HandleTypeOpaqueWin32Kmt)
                return BrovVulkConstants.VK_ERROR_INVALID_EXTERNAL_HANDLE;

            object? hold = inst.ReferenceGpuShare(GpuShareKind.Memory, *(ulong*)(import + ImportHandle), type == HandleTypeOpaqueWin32, out shared, out object? source,
                out shareHandle);
            if (hold == null)
                return BrovVulkConstants.VK_ERROR_INVALID_EXTERNAL_HANDLE;

            if (source is not ExportedMemory made || !made.Accepts(st, device, size, memoryTypeIndex)
                || !ExternalMemoryWin32.TryWriteHostImport(import, shared!, out importedFd))
            {
                inst.ReleaseGpuShare(hold);
                shared = null;
                return BrovVulkConstants.VK_ERROR_INVALID_EXTERNAL_HANDLE;
            }

            shareHold = hold;
            external = true;
            return BrovVulkConstants.VK_SUCCESS;
        }

        internal static int GetMemoryWin32Handle(GenState st, IGuestMemory inst, IntPtr device, IntPtr info, IntPtr handle)
        {
            IntPtr memory = *(IntPtr*)(info + GetHandleMemory);
            uint type = *(uint*)(info + GetHandleType);
            uint id = st.IdOf(memory, "VkDeviceMemory");

            // The Windows driver answers success and a null handle for memory not exported with the type.
            ExportedMemory? export = id != 0 ? st.Export(id) : null;
            if (export == null || !st.HasWin32Memory(device) || (type != HandleTypeOpaqueWin32 && type != HandleTypeOpaqueWin32Kmt) || (export.HandleTypes & type) == 0)
                return BrovVulkConstants.VK_SUCCESS;

            // One D3DKMT share backs both KMT and NT handles.
            if (!st.TryGetGpuShare(id, out object? hold, out uint globalHandle))
            {
                int rr = ExternalMemoryWin32.ExportHost(st.MemoryFdExport(device), device, memory, out SafeFileHandle? host);
                if (rr < 0)
                    return rr;

                if (!inst.TryShareGpuObject(GpuShareKind.Memory, host!, export, (export.HandleTypes & HandleTypeOpaqueWin32) != 0, out globalHandle, out hold))
                    return BrovVulkConstants.VK_ERROR_TOO_MANY_OBJECTS;
                st.KeepGpuShare(id, inst, hold, globalHandle);
            }

            ulong guest = type == HandleTypeOpaqueWin32Kmt ? globalHandle : inst.OpenGpuShareHandle(hold!, SharedResourceReadWrite);
            if (guest == 0)
                return BrovVulkConstants.VK_ERROR_TOO_MANY_OBJECTS;

            *(IntPtr*)handle = (IntPtr)(long)guest;
            return BrovVulkConstants.VK_SUCCESS;
        }

        // The spec rejects the opaque handle types here, and the guest has no D3D resources of its own.
        internal static int GetMemoryWin32HandleProperties(GenState st, IGuestMemory inst, IntPtr device, int handleType, IntPtr handle, IntPtr properties) =>
            BrovVulkConstants.VK_ERROR_INVALID_EXTERNAL_HANDLE;

        // Device-address flags and a dedicated allocation give the device no access; later binds decide it.
        private static bool PlainAllocationChain(IntPtr next, out bool dedicated)
        {
            bool flags = false;
            dedicated = false;
            for (; next != IntPtr.Zero; next = *(IntPtr*)(next + VkOffsets.NodePNext))
            {
                int type = *(int*)next;
                if (type == BrovVulkConstants.VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO && !flags
                    && *(uint*)(next + AllocationFlags) == BrovVulkConstants.VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT)
                    flags = true;
                else if (type == BrovVulkConstants.VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO && !dedicated)
                    dedicated = true;
                else
                    return false;
            }
            return true;
        }

        private static bool ImportTypeBitsAllow(IntPtr device, GenState.DeviceImport di, IntPtr host, uint memoryTypeIndex)
        {
            if (memoryTypeIndex >= 32)
                return false;
            byte* props = stackalloc byte[24];
            new Span<byte>(props, 24).Clear();
            *(int*)props = StMemoryHostPointerProperties;
            var fn = (delegate* unmanaged<IntPtr, uint, IntPtr, IntPtr, int>)di.GetHostPointerProps;
            if (fn(device, HandleTypeHostAllocation, host, (IntPtr)props) < 0)
                return false;
            uint bits = *(uint*)(props + 16);
            return (bits & (1u << (int)memoryTypeIndex)) != 0;
        }

        internal static int FreeMemory(GenReader r, GenState st, IGuestMemory inst)
        {
            IntPtr device = st.Lookup(r.ReadU32(), "VkDevice");
            uint memId = r.ReadU32();
            if (memId == 0)
                return 0;
            IntPtr memory = st.Lookup(memId, "VkDeviceMemory");
            if (memory == IntPtr.Zero)
                return 0;
            if (st.TryGetMapping(memId, out GenState.MapEntry e))
            {
                if (e.Shared && !inst.RestoreRegionBacking(e.GuestVa, e.Size) && inst.IsRegionMapped(e.GuestVa, e.Size))
                {
                    Utils.LogError($"[BrovVulk] guest range 0x{e.GuestVa:X}+0x{e.Size:X} could not be re-backed before vkFreeMemory, the memory is kept.");
                    return 0;
                }
                if (e.Mirrored)
                    inst.UnmirrorHostMemory(e.GuestVa, e.MirrorToken);
                BrovVulkApi.vkUnmapMemory(device, memory);
                st.RemoveMapping(memId);
            }
            if (!st.Retire.TryDeferFreeMemory(device, memory))
                BrovVulkApi.vkFreeMemory(device, memory, IntPtr.Zero);
            st.Forget(memId);
            return 0;
        }

        internal static int MapMemory(GenReader r, GenState st, IGuestMemory inst)
        {
            IntPtr device = st.Lookup(r.ReadU32(), "VkDevice");
            uint memId = r.ReadU32();
            IntPtr memory = st.Lookup(memId, "VkDeviceMemory");
            ulong offset = r.ReadU64();
            ulong size = r.ReadU64();
            uint flags = r.ReadU32();
            ulong guestVa = r.ReadU64();
            if (memory == IntPtr.Zero || guestVa == 0 || size == 0 || size > MaxMapBytes || st.HasMapping(memId))
                return VkErrorMemoryMapFailed;
            if (!st.IsMemoryRangeInsideAllocation(memId, offset, size))
                return VkErrorMemoryMapFailed;
            if (!inst.IsRegionMapped(guestVa, size))
                return VkErrorMemoryMapFailed;
            bool imported = st.IsImportedMemory(memId);
            IntPtr hostPtr = IntPtr.Zero;
            int rr = (int)BrovVulkApi.vkMapMemory(device, memory, offset, size, flags, (IntPtr)(&hostPtr));
            if (rr < 0)
                return rr;
            if (hostPtr == IntPtr.Zero)
            {
                BrovVulkApi.vkUnmapMemory(device, memory);
                return VkErrorMemoryMapFailed;
            }
            bool shared = false;
            bool mirrored = false;
            ulong token = 0;
            if (!imported)
            {
                bool viewable = false;
                IntPtr storage = IntPtr.Zero;
                ulong stored = 0;
                bool viewableStorage = st.ViewableStorageCount != 0 && st.TryGetViewableStorage(memId, out storage, out stored);
                if (viewableStorage && (offset & PageMask) == 0)
                {
                    ulong span = (size + PageMask) & ~PageMask;
                    viewable = offset <= stored && span <= stored - offset && inst.RebackRegionWithHostMemory(guestVa, span, storage + (nint)offset);
                    if (viewable)
                    {
                        hostPtr = storage + (nint)offset;
                        size = span;
                    }
                }
                if (viewableStorage && !viewable)
                    ImportStats.Record(ImportOutcome.MappingViewableMissed, size);
                shared = viewable || inst.RebackRegionWithHostMemory(guestVa, size, hostPtr);
                mirrored = !shared && inst.MirrorHostMemory(guestVa, size, hostPtr, out token);
                ImportStats.Record(viewable ? ImportOutcome.MappingViewable : shared ? ImportOutcome.MappingShared
                    : mirrored ? ImportOutcome.MappingMirrored : ImportOutcome.MappingCopied, size);
                if (!shared && !mirrored)
                    CopyHostToGuest(inst, hostPtr, guestVa, size);
            }

            st.AddMapping(memId, hostPtr, guestVa, offset, size, imported, shared, mirrored ? token : 0);
            return rr;
        }

        internal static int UnmapMemory(GenReader r, GenState st, IGuestMemory inst)
        {
            IntPtr device = st.Lookup(r.ReadU32(), "VkDevice");
            uint memId = r.ReadU32();
            IntPtr memory = st.Lookup(memId, "VkDeviceMemory");
            if (memory == IntPtr.Zero || !st.TryGetMapping(memId, out GenState.MapEntry e))
                return 0;
            if (e.Shared)
            {
                if (inst.RestoreRegionBacking(e.GuestVa, e.Size))
                {
                    if (st.ViewableStorageCount == 0 || !st.TryGetViewableStorage(memId, out _, out _))
                        CopyHostToGuest(inst, e.HostPtr, e.GuestVa, e.Size);
                }
                else if (inst.IsRegionMapped(e.GuestVa, e.Size))
                {
                    Utils.LogError($"[BrovVulk] guest range 0x{e.GuestVa:X}+0x{e.Size:X} could not be re-backed, the host mapping is kept.");
                    return 0;
                }
            }
            else if (e.Mirrored && inst.UnmirrorHostMemory(e.GuestVa, e.MirrorToken))
            {
            }
            else if (!e.Imported && inst.IsRegionMapped(e.GuestVa, e.Size))
            {
                CopyGuestToHost(inst, e.GuestVa, e.HostPtr, e.Size);
            }

            BrovVulkApi.vkUnmapMemory(device, memory);
            st.RemoveMapping(memId);
            return 0;
        }

        internal static int FlushMappedMemoryRanges(GenReader r, GenState st, IGuestMemory inst) =>
            SyncRanges(r, st, inst, invalidate: false);

        internal static int InvalidateMappedMemoryRanges(GenReader r, GenState st, IGuestMemory inst) =>
            SyncRanges(r, st, inst, invalidate: true);

        internal static void SyncAllMappingsToHost(GenState st, IGuestMemory inst)
        {
            int copied = 0;
            ulong bytes = 0;
            List<uint>? lost = null;
            foreach (GenState.MapEntry e in st.Mappings)
            {
                if (e.Mirrored && inst.FlushMirror(e.GuestVa, e.MirrorToken, e.UploadOnly))
                    continue;
                if (e.Mirrored)
                    (lost ??= new List<uint>()).Add(e.Id);
                if (!e.Imported && !e.Shared && inst.IsRegionMapped(e.GuestVa, e.Size))
                {
                    CopyGuestToHost(inst, e.GuestVa, e.HostPtr, e.Size);
                    copied++;
                    bytes += e.Size;
                }
            }

            if (lost != null)
                StopMirroring(st, inst, lost);
            ImportStats.RecordSync(copied, bytes);
        }

        private static void StopMirroring(GenState st, IGuestMemory inst, List<uint> ids)
        {
            foreach (uint id in ids)
            {
                if (st.TryGetMapping(id, out GenState.MapEntry e) && e.Mirrored)
                    StopMirroring(st, inst, e);
            }
        }

        private static void StopMirroring(GenState st, IGuestMemory inst, GenState.MapEntry entry)
        {
            inst.UnmirrorHostMemory(entry.GuestVa, entry.MirrorToken);
            st.CopyMapping(entry.Id);
        }

        internal static void EndUpload(GenState st, IGuestMemory inst, GenState.MapEntry entry)
        {
            if (!inst.InvalidateMirror(entry.GuestVa, entry.MirrorToken))
                StopMirroring(st, inst, entry);
        }

        // Non-coherent memory waits for vkInvalidateMappedMemoryRanges.
        internal static void WorkFinished(GenState st, IGuestMemory inst)
        {
            List<uint>? lost = null;
            foreach (GenState.MapEntry e in st.Mappings)
            {
                if (!e.Mirrored || !e.Coherent)
                    continue;
                if (e.UploadOnly)
                {
                    ImportStats.Record(ImportOutcome.UploadInvalidationSkipped, e.Size);
                    continue;
                }
                if (!inst.InvalidateMirror(e.GuestVa, e.MirrorToken))
                    (lost ??= new List<uint>()).Add(e.Id);
            }

            if (lost != null)
                StopMirroring(st, inst, lost);
        }

        internal static void FencesWaited(GenState st, IGuestMemory inst, IntPtr device, uint count, IntPtr fences)
        {
            bool newer = false;
            for (uint k = 0; k < count; k++)
            {
                IntPtr fence = ((IntPtr*)fences)[k];
                if (fence != IntPtr.Zero && BrovVulkApi.vkGetFenceStatus(device, fence) == 0)
                    newer |= st.FenceSignalled(fence);
            }
            if (newer)
                WorkFinished(st, inst);
        }

        internal static void FenceSignalled(GenState st, IGuestMemory inst, IntPtr fence)
        {
            if (st.FenceSignalled(fence))
                WorkFinished(st, inst);
        }

        internal static void FencesReset(GenState st, uint count, IntPtr fences)
        {
            for (uint k = 0; k < count; k++)
                st.FenceReset(((IntPtr*)fences)[k]);
        }

        internal static void SemaphoresWaited(GenState st, IGuestMemory inst, IntPtr device, IntPtr waitInfo)
        {
            uint count = *(uint*)(waitInfo + SemaphoreWaitCount);
            IntPtr semaphores = *(IntPtr*)(waitInfo + SemaphoreWaitSemaphores);
            bool newer = false;
            for (uint k = 0; k < count && semaphores != IntPtr.Zero; k++)
                newer |= TimelineAdvanced(st, device, ((IntPtr*)semaphores)[k]);
            if (newer)
                WorkFinished(st, inst);
        }

        internal static void SemaphoreValue(GenState st, IGuestMemory inst, IntPtr device, IntPtr semaphore)
        {
            if (TimelineAdvanced(st, device, semaphore))
                WorkFinished(st, inst);
        }

        private static bool TimelineAdvanced(GenState st, IntPtr device, IntPtr semaphore)
        {
            ulong value = 0;
            return semaphore != IntPtr.Zero && BrovVulkApi.vkGetSemaphoreCounterValue(device, semaphore, (IntPtr)(&value)) == 0
                && st.TimelineAdvanced(semaphore, value);
        }

        private static readonly int SemaphoreWaitCount = BrovVulkLayout.MemberOffset["VkSemaphoreWaitInfo.semaphoreCount"];
        private static readonly int SemaphoreWaitSemaphores = BrovVulkLayout.MemberOffset["VkSemaphoreWaitInfo.pSemaphores"];

        internal static void ReleaseMappings(GenState st, IGuestMemory inst, uint owner)
        {
            List<GenState.MapEntry>? taken = st.TakeMappings(owner);
            if (taken == null)
                return;

            foreach (GenState.MapEntry e in taken)
            {
                if (e.Shared && !inst.RestoreRegionBacking(e.GuestVa, e.Size) && inst.IsRegionMapped(e.GuestVa, e.Size))
                    Utils.LogError($"[BrovVulk] guest range 0x{e.GuestVa:X}+0x{e.Size:X} could not be re-backed, it still aliases driver memory.");
                if (e.Mirrored)
                    inst.UnmirrorHostMemory(e.GuestVa, e.MirrorToken);
            }
        }

        private static int SyncRanges(GenReader r, GenState st, IGuestMemory inst, bool invalidate)
        {
            IntPtr device = st.Lookup(r.ReadU32(), "VkDevice");
            uint count = r.ReadU32();
            if (count > MaxRanges)
                throw new InvalidOperationException($"BrovVulk generic: mapped range count {count} exceeds cap.");
            IntPtr ranges = count > 0 ? st.Alloc(BrovVulkGenStruct.CheckedBytes(count, RangeStride)) : IntPtr.Zero;
            IntPtr spans = count > 0 ? st.Alloc(BrovVulkGenStruct.CheckedBytes(count, 24)) : IntPtr.Zero;
            for (uint k = 0; k < count; k++)
            {
                uint memId = r.ReadU32();
                ulong offset = r.ReadU64();
                ulong size = r.ReadU64();
                IntPtr memory = st.Lookup(memId, "VkDeviceMemory");
                if (memory == IntPtr.Zero || !st.TryGetMapping(memId, out GenState.MapEntry e) || offset < e.MapOffset)
                    throw new InvalidOperationException("BrovVulk generic: mapped range outside mapping.");
                ulong rel = offset - e.MapOffset;
                if (rel > e.Size)
                    throw new InvalidOperationException("BrovVulk generic: mapped range outside mapping.");
                ulong len = size == VkWholeSize ? e.Size - rel : size;
                if (len > e.Size - rel)
                    throw new InvalidOperationException("BrovVulk generic: mapped range outside mapping.");
                byte* rp = (byte*)ranges + k * RangeStride;
                *(int*)rp = VkStructureTypeMappedMemoryRange;
                *(IntPtr*)(rp + 16) = memory;
                *(ulong*)(rp + 24) = offset;
                *(ulong*)(rp + 32) = size;
                ulong* sp = (ulong*)((byte*)spans + k * 24);
                sp[0] = (ulong)(long)e.HostPtr + rel;
                sp[1] = e.GuestVa + rel;
                if (e.Mirrored && (invalidate ? inst.InvalidateMirror(e.GuestVa, e.MirrorToken) : inst.FlushMirror(e.GuestVa, e.MirrorToken)))
                {
                    sp[2] = 0;
                    continue;
                }
                if (e.Mirrored)
                {
                    inst.UnmirrorHostMemory(e.GuestVa, e.MirrorToken);
                    st.CopyMapping(memId);
                    e = e.Copied();
                }
                sp[2] = e.NeedsCopy ? len : 0;
                if (!invalidate && e.NeedsCopy && len > 0)
                {
                    EnsureGuestRange(inst, sp[1], len);
                    CopyGuestToHost(inst, sp[1], (IntPtr)(long)sp[0], len);
                }
            }
            int rr = (int)(invalidate
                ? BrovVulkApi.vkInvalidateMappedMemoryRanges(device, count, ranges)
                : BrovVulkApi.vkFlushMappedMemoryRanges(device, count, ranges));
            if (invalidate && rr >= 0)
                for (uint k = 0; k < count; k++)
                {
                    ulong* sp = (ulong*)((byte*)spans + k * 24);
                    if (sp[2] == 0)
                        continue;
                    EnsureGuestRange(inst, sp[1], sp[2]);
                    CopyHostToGuest(inst, (IntPtr)(long)sp[0], sp[1], sp[2]);
                }
            return rr;
        }

        private static void EnsureGuestRange(IGuestMemory inst, ulong guestVa, ulong size)
        {
            if (!inst.IsRegionMapped(guestVa, size))
                throw new InvalidOperationException("BrovVulk generic: mapped range guest memory not mapped.");
        }

        private static void CopyGuestToHost(IGuestMemory inst, ulong guestVa, IntPtr hostPtr, ulong size)
        {
            ulong done = 0;
            while (done < size)
            {
                int chunk = (int)Math.Min((ulong)CopyChunk, size - done);
                if (!inst.ReadMemory(guestVa + done, new Span<byte>((byte*)hostPtr + done, chunk)))
                    throw new InvalidOperationException("BrovVulk generic: guest memory read failed.");
                done += (ulong)chunk;
            }
        }

        private static void CopyHostToGuest(IGuestMemory inst, IntPtr hostPtr, ulong guestVa, ulong size)
        {
            ulong done = 0;
            while (done < size)
            {
                int chunk = (int)Math.Min((ulong)CopyChunk, size - done);
                if (!inst.WriteMemory(guestVa + done, new ReadOnlySpan<byte>((byte*)hostPtr + done, chunk)))
                    throw new InvalidOperationException("BrovVulk generic: guest memory write failed.");
                done += (ulong)chunk;
            }
        }

        internal enum ImportOutcome
        {
            Imported,
            NoGuestBounce,
            DeviceLacksHostImport,
            BounceTooSmall,
            GuestRangeNotResolvable,
            HostPointerMisaligned,
            MemoryTypeNotImportable,
            BackingNotPinnable,
            DriverRejectedImport,
            DeviceImportReady,
            DeviceExtensionAbsent,
            DeviceProcAddrMissing,
            DeviceAlignmentUnusable,
            MappingShared,
            MappingMirrored,
            MappingCopied,
            UploadInvalidationSkipped,
            ExternalMemory,
            MappingViewable,
            MappingViewableMissed,
            ViewableUnavailable,
            ViewableDeviceRefused,
            ViewableDeviceReady,
            ViewableProcAddrMissing,
            ViewableSelfTestFailed,
            ViewableAllocated,
            ViewableOverBudget,
            ViewableBufferFailed,
            ViewableImportFailed,
            ViewableAdoptFailed,
        }

        /// <summary>
        /// Set BROVVULK_IMPORT_STATS=1 to record why host-pointer import falls back to the copy path,
        /// and what the fallback costs per queue submit.
        /// </summary>
        internal static class ImportStats
        {
            private static readonly PeriodicStats Log = new PeriodicStats("BROVVULK_IMPORT_STATS", "BrovVulk import stats:", Describe);

            internal static bool Enabled => Log.Enabled;

            private static readonly int[] Counts = new int[Enum.GetValues<ImportOutcome>().Length];
            private static readonly ulong[] Bytes = new ulong[Enum.GetValues<ImportOutcome>().Length];

            private static long _syncCalls;
            private static long _syncMappings;
            private static ulong _syncBytes;

            internal static void Record(ImportOutcome outcome, ulong size)
            {
                if (!Enabled)
                    return;

                Counts[(int)outcome]++;
                Bytes[(int)outcome] += size;
                Log.Tick();
            }

            internal static void RecordSync(int mappings, ulong bytes)
            {
                if (!Enabled)
                    return;

                _syncCalls++;
                _syncMappings += mappings;
                _syncBytes += bytes;
                Log.Tick();
            }

            // Coherent allocations whose memory type the import refused, by size class.
            private static readonly ulong[] SizeLimits = { 64UL << 10, 256UL << 10, 1UL << 20, 4UL << 20, 16UL << 20, 64UL << 20, 256UL << 20 };
            private static readonly int[] RefusedCounts = new int[SizeLimits.Length + 1];
            private static readonly int[] RefusedMayWrite = new int[SizeLimits.Length + 1];
            private static ulong _refusedLive;
            private static ulong _refusedPeak;
            private static ulong _refusedLiveMayWrite;

            // pNext chains of coherent allocations that were not imported.
            private static readonly Dictionary<int, int> ChainTypes = new Dictionary<int, int>();
            private static readonly Dictionary<uint, int> AllocateFlags = new Dictionary<uint, int>();
            private static int _emptyChains;
            private const int MaxChainKinds = 32;
            private const int MaxChainLength = 16;

            internal static unsafe void RecordChain(IntPtr next, int flagsOffset)
            {
                if (next == IntPtr.Zero)
                    _emptyChains++;
                int depth = 0;
                for (IntPtr node = next; node != IntPtr.Zero && depth < MaxChainLength; node = *(IntPtr*)(node + VkOffsets.NodePNext), depth++)
                {
                    int type = *(int*)node;
                    if (ChainTypes.TryGetValue(type, out int seen))
                        ChainTypes[type] = seen + 1;
                    else if (ChainTypes.Count < MaxChainKinds)
                        ChainTypes[type] = 1;
                    if (type != BrovVulkConstants.VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO)
                        continue;
                    uint flags = *(uint*)(node + flagsOffset);
                    if (AllocateFlags.TryGetValue(flags, out int same))
                        AllocateFlags[flags] = same + 1;
                    else if (AllocateFlags.Count < MaxChainKinds)
                        AllocateFlags[flags] = 1;
                }
                Log.Tick();
            }

            private static int SizeClass(ulong size)
            {
                int index = 0;
                while (index < SizeLimits.Length && size > SizeLimits[index])
                    index++;
                return index;
            }

            internal static void RefusedCoherent(ulong size, bool mayWrite)
            {
                RefusedCounts[SizeClass(size)]++;
                _refusedLive += size;
                _refusedPeak = Math.Max(_refusedPeak, _refusedLive);
                if (mayWrite)
                    RefusedCoherentMayWrite(size);
                Log.Tick();
            }

            internal static void RefusedCoherentMayWrite(ulong size)
            {
                RefusedMayWrite[SizeClass(size)]++;
                _refusedLiveMayWrite += size;
            }

            internal static void ForgetRefusedCoherent(ulong size, bool mayWrite)
            {
                _refusedLive -= Math.Min(_refusedLive, size);
                if (mayWrite)
                    _refusedLiveMayWrite -= Math.Min(_refusedLiveMayWrite, size);
            }

            private static void Describe(StringBuilder sb)
            {
                for (int i = 0; i < Counts.Length; i++)
                {
                    if (Counts[i] == 0)
                        continue;
                    sb.Append(' ').Append((ImportOutcome)i).Append('=').Append(Counts[i]).Append('(');
                    if (Bytes[i] >= 1UL << 20)
                        sb.Append(Bytes[i] >> 20).Append(" MB)");
                    else
                        sb.Append(Bytes[i]).Append("B)");
                }

                sb.Append(" | submits=").Append(_syncCalls)
                  .Append(" mappingsCopied=").Append(_syncMappings)
                  .Append(" copied=").Append(_syncBytes >> 20).Append(" MB");

                if (_syncCalls != 0)
                    sb.Append(" avgPerSubmit=").Append((_syncBytes / (ulong)_syncCalls) >> 10).Append(" KB");

                if (_emptyChains != 0 || ChainTypes.Count != 0)
                {
                    sb.Append(" | coherentChains empty=").Append(_emptyChains);
                    foreach (KeyValuePair<int, int> entry in ChainTypes)
                        sb.Append(" sType").Append(entry.Key).Append('=').Append(entry.Value);
                    foreach (KeyValuePair<uint, int> entry in AllocateFlags)
                        sb.Append(" flags0x").Append(entry.Key.ToString("x")).Append('=').Append(entry.Value);
                }

                if (_refusedPeak == 0)
                    return;
                sb.Append(" | refusedCoherent sizes(count/mayWrite)=");
                for (int i = 0; i < RefusedCounts.Length; i++)
                {
                    sb.Append(i == 0 ? "" : " ").Append(i < SizeLimits.Length ? "<=" : ">");
                    ulong limit = SizeLimits[Math.Min(i, SizeLimits.Length - 1)];
                    sb.Append(limit >= 1UL << 20 ? $"{limit >> 20}M" : $"{limit >> 10}K");
                    sb.Append(':').Append(RefusedCounts[i]).Append('/').Append(RefusedMayWrite[i]);
                }
                sb.Append(" live=").Append(_refusedLive >> 10).Append(" KB peak=").Append(_refusedPeak >> 10)
                  .Append(" KB liveMayWrite=").Append(_refusedLiveMayWrite >> 10).Append(" KB");
            }
        }
    }
}
