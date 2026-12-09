using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Emulation.OS.Windows
{
    // Guest NT and KMT types map to OPAQUE_WIN32 on Windows and OPAQUE_FD on Linux and Android.
    internal static unsafe class ExternalMemoryWin32
    {
        internal const string GuestExtension = "VK_KHR_external_memory_win32";
        private const string FdExtension = "VK_KHR_external_memory_fd";

        internal const uint OpaqueWin32 = (uint)BrovVulkConstants.VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT;
        internal const uint OpaqueWin32Kmt = (uint)BrovVulkConstants.VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT;
        private const uint OpaqueFd = (uint)BrovVulkConstants.VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
        private const uint GuestTypes = OpaqueWin32 | OpaqueWin32Kmt;

        private const int StImportMemoryFdInfo = BrovVulkConstants.VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR;
        private const int StMemoryGetFdInfo = BrovVulkConstants.VK_STRUCTURE_TYPE_MEMORY_GET_FD_INFO_KHR;
        private static readonly int ImportFdHandleType = BrovVulkLayout.MemberOffset["VkImportMemoryFdInfoKHR.handleType"];
        private static readonly int ImportFd = BrovVulkLayout.MemberOffset["VkImportMemoryFdInfoKHR.fd"];
        private static readonly int GetFdMemory = BrovVulkLayout.MemberOffset["VkMemoryGetFdInfoKHR.memory"];
        private static readonly int GetFdHandleType = BrovVulkLayout.MemberOffset["VkMemoryGetFdInfoKHR.handleType"];
        private static readonly int GetFdInfoSize = BrovVulkLayout.StructSize["VkMemoryGetFdInfoKHR"];

        // F_DUPFD_CLOEXEC
        private const int DuplicateDescriptorCloseOnExec = 1030;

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

        // Android is Linux here.
        private static bool UsesFd => GeneralHelper.IsLinux;

        private static uint HostType => UsesFd ? OpaqueFd : OpaqueWin32;

        internal static uint ToHost(uint types) => (types & GuestTypes) == 0 ? types : (types & ~GuestTypes) | HostType;

        // Linux host handle types stay private to the host.
        private static uint ToGuest(uint types)
        {
            uint kept = UsesFd ? 0 : types & ~OpaqueWin32Kmt;
            return (types & HostType) != 0 ? kept | GuestTypes : kept;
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

        internal static void BufferInfo(IntPtr info) => *(uint*)(info + BufferInfoHandleType) = ToHost(*(uint*)(info + BufferInfoHandleType));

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
                    *(uint*)(node + offset) = ToHost(*(uint*)(node + offset));
            }
        }

        // The driver takes ownership of the duplicate fd when allocation succeeds.
        internal static bool TryWriteHostImport(IntPtr node, SafeHandle share, out SafeFileHandle? duplicate)
        {
            duplicate = null;
            if (!UsesFd)
            {
                *(uint*)(node + ImportWin32HandleType) = OpaqueWin32;
                *(IntPtr*)(node + ImportWin32Handle) = share.DangerousGetHandle();
                return true;
            }

            int fd = NativeUnixImports.Fcntl((int)share.DangerousGetHandle(), DuplicateDescriptorCloseOnExec, 0);
            if (fd < 0)
                return false;

            duplicate = new SafeFileHandle(fd, ownsHandle: true);
            *(int*)node = StImportMemoryFdInfo;
            *(uint*)(node + ImportFdHandleType) = OpaqueFd;
            *(int*)(node + ImportFd) = fd;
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
                *(uint*)(info + GetWin32HandleType) = OpaqueWin32;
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
            *(uint*)(fdInfo + GetFdHandleType) = OpaqueFd;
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
        private readonly byte[]? DeviceUuid;
        private readonly byte[]? DriverUuid;

        private ExportedMemory(uint handleTypes, ulong size, uint memoryTypeIndex, byte[]? deviceUuid, byte[]? driverUuid)
        {
            HandleTypes = handleTypes;
            Size = size;
            MemoryTypeIndex = memoryTypeIndex;
            DeviceUuid = deviceUuid;
            DriverUuid = driverUuid;
        }

        internal static ExportedMemory Of(GenState st, IntPtr device, uint handleTypes, ulong size, uint memoryTypeIndex)
        {
            Identify(st, device, out byte[]? deviceUuid, out byte[]? driverUuid);
            return new ExportedMemory(handleTypes, size, memoryTypeIndex, deviceUuid, driverUuid);
        }

        internal bool Accepts(GenState st, IntPtr device, ulong size, uint memoryTypeIndex)
        {
            Identify(st, device, out byte[]? deviceUuid, out byte[]? driverUuid);
            return size == Size && memoryTypeIndex == MemoryTypeIndex && SameUuid(deviceUuid, DeviceUuid) && SameUuid(driverUuid, DriverUuid);
        }

        private static void Identify(GenState st, IntPtr device, out byte[]? deviceUuid, out byte[]? driverUuid)
        {
            deviceUuid = null;
            driverUuid = null;
            if (!st.TryGetDevicePhysical(device, out IntPtr physicalDevice))
                return;

            VulkanStandIns.DeviceGaps gaps = VulkanStandIns.Gaps(physicalDevice);
            deviceUuid = gaps.DeviceUuid;
            driverUuid = gaps.DriverUuid;
        }

        private static bool SameUuid(byte[]? a, byte[]? b) => a == null ? b == null : b != null && a.AsSpan().SequenceEqual(b);
    }
}
