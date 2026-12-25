using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal static unsafe class ExternalMemoryWin32
    {
        internal const string GuestExtension = "VK_KHR_external_memory_win32";
        private const string FdExtension = "VK_KHR_external_memory_fd";

        private const int StImportMemoryFdInfo = BrovVulkConstants.VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR;
        private const int StMemoryGetFdInfo = BrovVulkConstants.VK_STRUCTURE_TYPE_MEMORY_GET_FD_INFO_KHR;
        private static readonly int ImportFdHandleType = BrovVulkLayout.MemberOffset["VkImportMemoryFdInfoKHR.handleType"];
        private static readonly int ImportFd = BrovVulkLayout.MemberOffset["VkImportMemoryFdInfoKHR.fd"];
        private static readonly int GetFdMemory = BrovVulkLayout.MemberOffset["VkMemoryGetFdInfoKHR.memory"];
        private static readonly int GetFdHandleType = BrovVulkLayout.MemberOffset["VkMemoryGetFdInfoKHR.handleType"];
        private static readonly int GetFdInfoSize = BrovVulkLayout.StructSize["VkMemoryGetFdInfoKHR"];

        private static readonly IntPtr FdExtensionName = Marshal.StringToHGlobalAnsi(FdExtension);
        private static readonly IntPtr GetMemoryFdName = Marshal.StringToHGlobalAnsi("vkGetMemoryFdKHR");

        private static readonly int ImageCreateHandleTypes = BrovVulkLayout.MemberOffset["VkExternalMemoryImageCreateInfo.handleTypes"];
        private static readonly int BufferCreateHandleTypes = BrovVulkLayout.MemberOffset["VkExternalMemoryBufferCreateInfo.handleTypes"];
        private static readonly int ImageFormatInfoHandleType = BrovVulkLayout.MemberOffset["VkPhysicalDeviceExternalImageFormatInfo.handleType"];
        private static readonly int BufferInfoHandleType = BrovVulkLayout.MemberOffset["VkPhysicalDeviceExternalBufferInfo.handleType"];
        private static readonly int ImageFormatMemoryProperties = BrovVulkLayout.MemberOffset["VkExternalImageFormatProperties.externalMemoryProperties"];
        private static readonly int BufferMemoryProperties = BrovVulkLayout.MemberOffset["VkExternalBufferProperties.externalMemoryProperties"];
        private static readonly int ExportFromImported = BrovVulkLayout.MemberOffset["VkExternalMemoryProperties.exportFromImportedHandleTypes"];
        private static readonly int Compatible = BrovVulkLayout.MemberOffset["VkExternalMemoryProperties.compatibleHandleTypes"];
        private static readonly int ImportWin32HandleType = BrovVulkLayout.MemberOffset["VkImportMemoryWin32HandleInfoKHR.handleType"];
        private static readonly int ImportWin32Handle = BrovVulkLayout.MemberOffset["VkImportMemoryWin32HandleInfoKHR.handle"];
        private static readonly int GetWin32Memory = BrovVulkLayout.MemberOffset["VkMemoryGetWin32HandleInfoKHR.memory"];
        private static readonly int GetWin32HandleType = BrovVulkLayout.MemberOffset["VkMemoryGetWin32HandleInfoKHR.handleType"];
        private static readonly int GetWin32InfoSize = BrovVulkLayout.StructSize["VkMemoryGetWin32HandleInfoKHR"];

        private static bool UsesFd => ExternalHandles.UsesFd;

        // Linux host handle types stay private to the host.
        private static uint ToGuest(uint types)
        {
            uint kept = UsesFd ? 0 : types & ~ExternalHandles.OpaqueWin32Kmt;
            return (types & ExternalHandles.HostType) != 0 ? kept | ExternalHandles.GuestTypes : kept;
        }

        internal static bool Advertises(Dictionary<string, uint> hostExtensions) => UsesFd && hostExtensions.ContainsKey(FdExtension);

        internal static IntPtr HostExtensionName(IntPtr guestName) => UsesFd ? FdExtensionName : guestName;

        internal static IntPtr LoadDevice(IntPtr device) => UsesFd ? BrovVulkApi.vkGetDeviceProcAddr(device, GetMemoryFdName) : IntPtr.Zero;

        internal static void CreateImage(IntPtr createInfo) =>
            RewriteChain(createInfo, BrovVulkConstants.VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO, ImageCreateHandleTypes);

        internal static void CreateBuffer(IntPtr createInfo) =>
            RewriteChain(createInfo, BrovVulkConstants.VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, BufferCreateHandleTypes);

        internal static void ImageFormatInfo(IntPtr info) =>
            RewriteChain(info, BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO, ImageFormatInfoHandleType);

        internal static void ImageFormatProperties(IntPtr properties)
        {
            for (IntPtr node = *(IntPtr*)(properties + VkOffsets.NodePNext); node != IntPtr.Zero; node = *(IntPtr*)(node + VkOffsets.NodePNext))
            {
                if (*(int*)node == BrovVulkConstants.VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES)
                    MemoryPropertiesToGuest(node + ImageFormatMemoryProperties);
            }
        }

        internal static void BufferInfo(IntPtr info) => *(uint*)(info + BufferInfoHandleType) = ExternalHandles.ToHost(*(uint*)(info + BufferInfoHandleType));

        internal static void BufferProperties(IntPtr properties) => MemoryPropertiesToGuest(properties + BufferMemoryProperties);

        private static void MemoryPropertiesToGuest(IntPtr memoryProperties)
        {
            *(uint*)(memoryProperties + ExportFromImported) = ToGuest(*(uint*)(memoryProperties + ExportFromImported));
            *(uint*)(memoryProperties + Compatible) = ToGuest(*(uint*)(memoryProperties + Compatible));
        }

        private static void RewriteChain(IntPtr info, int sType, int offset)
        {
            for (IntPtr node = *(IntPtr*)(info + VkOffsets.NodePNext); node != IntPtr.Zero; node = *(IntPtr*)(node + VkOffsets.NodePNext))
            {
                if (*(int*)node == sType)
                    *(uint*)(node + offset) = ExternalHandles.ToHost(*(uint*)(node + offset));
            }
        }

        // The driver takes ownership of the duplicate fd when allocation succeeds.
        internal static bool TryWriteHostImport(IntPtr node, SafeHandle share, out SafeFileHandle? duplicate)
        {
            duplicate = null;
            if (!UsesFd)
            {
                *(uint*)(node + ImportWin32HandleType) = ExternalHandles.OpaqueWin32;
                *(IntPtr*)(node + ImportWin32Handle) = share.DangerousGetHandle();
                return true;
            }

            duplicate = ExternalHandles.DuplicateFd(share);
            if (duplicate == null)
                return false;

            *(int*)node = StImportMemoryFdInfo;
            *(uint*)(node + ImportFdHandleType) = ExternalHandles.OpaqueFd;
            *(int*)(node + ImportFd) = (int)duplicate.DangerousGetHandle();
            return true;
        }

        // The caller owns the exported handle or fd.
        internal static int ExportHost(IntPtr getMemoryFd, IntPtr device, IntPtr memory, out SafeFileHandle? host)
        {
            host = null;
            if (!UsesFd)
            {
                byte* info = stackalloc byte[GetWin32InfoSize];
                new Span<byte>(info, GetWin32InfoSize).Clear();
                *(int*)info = BrovVulkConstants.VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR;
                *(IntPtr*)(info + GetWin32Memory) = memory;
                *(uint*)(info + GetWin32HandleType) = ExternalHandles.OpaqueWin32;
                IntPtr handle = IntPtr.Zero;
                int rr = (int)BrovVulkApi.vkGetMemoryWin32HandleKHR(device, (IntPtr)info, (IntPtr)(&handle));
                if (rr >= 0 && handle != IntPtr.Zero)
                    host = new SafeFileHandle(handle, ownsHandle: true);
                return rr >= 0 && host == null ? BrovVulkConstants.VK_ERROR_INVALID_EXTERNAL_HANDLE : rr;
            }

            if (getMemoryFd == IntPtr.Zero)
                return BrovVulkConstants.VK_ERROR_INVALID_EXTERNAL_HANDLE;

            byte* fdInfo = stackalloc byte[GetFdInfoSize];
            new Span<byte>(fdInfo, GetFdInfoSize).Clear();
            *(int*)fdInfo = StMemoryGetFdInfo;
            *(IntPtr*)(fdInfo + GetFdMemory) = memory;
            *(uint*)(fdInfo + GetFdHandleType) = ExternalHandles.OpaqueFd;
            int fd = -1;
            int result = ((delegate* unmanaged<IntPtr, IntPtr, int*, int>)getMemoryFd)(device, (IntPtr)fdInfo, &fd);
            if (result >= 0 && fd >= 0)
                host = new SafeFileHandle(fd, ownsHandle: true);
            return result >= 0 && host == null ? BrovVulkConstants.VK_ERROR_INVALID_EXTERNAL_HANDLE : result;
        }
    }

    // Vulkan imports must match the export's size, memory type, device UUID and driver UUID.
    internal sealed class ExportedMemory
    {
        internal readonly uint HandleTypes;
        private readonly ulong Size;
        private readonly uint MemoryTypeIndex;
        private readonly ExportedFrom From;

        internal ExportedMemory(GenState st, IntPtr device, uint handleTypes, ulong size, uint memoryTypeIndex)
        {
            HandleTypes = handleTypes;
            Size = size;
            MemoryTypeIndex = memoryTypeIndex;
            From = new ExportedFrom(st, device);
        }

        internal bool Accepts(GenState st, IntPtr device, ulong size, uint memoryTypeIndex) =>
            size == Size && memoryTypeIndex == MemoryTypeIndex && From.IsSame(new ExportedFrom(st, device));
    }
}
