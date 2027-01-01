using System;
using System.Buffers;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace Brovan.Core.Emulation.OS.Windows
{
    // The conditions of VKD3D-Proton 3.2 (libs/vkd3d/device.c), asked of the device as the guest sees it.
    internal static unsafe class Direct3D12Support
    {
        // The largest shader visible heap that Direct3D 12 promises.
        private const uint HeapDescriptors = 1_000_000;

        private const uint UavSlots = 64;
        private const int MaxQueueFamilies = 64;
        private const string MutableDescriptors = "VK_EXT_mutable_descriptor_type";

        // VK_FORMAT_FEATURE_2_STORAGE_READ_WITHOUT_FORMAT_BIT, which does not fit the generated constants.
        private const ulong ReadWithoutFormat = 1ul << 31;

        private static readonly int[] TypedLoadFormats =
        {
            BrovVulkConstants.VK_FORMAT_R32_SFLOAT, BrovVulkConstants.VK_FORMAT_R32_UINT, BrovVulkConstants.VK_FORMAT_R32_SINT,
            BrovVulkConstants.VK_FORMAT_R32G32B32A32_SFLOAT, BrovVulkConstants.VK_FORMAT_R32G32B32A32_UINT, BrovVulkConstants.VK_FORMAT_R32G32B32A32_SINT,
            BrovVulkConstants.VK_FORMAT_R16G16B16A16_SFLOAT, BrovVulkConstants.VK_FORMAT_R16G16B16A16_UINT, BrovVulkConstants.VK_FORMAT_R16G16B16A16_SINT,
            BrovVulkConstants.VK_FORMAT_R8G8B8A8_UNORM, BrovVulkConstants.VK_FORMAT_R8G8B8A8_UINT, BrovVulkConstants.VK_FORMAT_R8G8B8A8_SINT,
            BrovVulkConstants.VK_FORMAT_R16_SFLOAT, BrovVulkConstants.VK_FORMAT_R16_UINT, BrovVulkConstants.VK_FORMAT_R16_SINT,
            BrovVulkConstants.VK_FORMAT_R8_UNORM, BrovVulkConstants.VK_FORMAT_R8_UINT, BrovVulkConstants.VK_FORMAT_R8_SINT,
        };

        internal static string StateJson()
        {
            string? card = null, level = null;
            bool? bigHeap = null;
            IntPtr instance = CreateInstance();
            if (instance != IntPtr.Zero)
            {
                try
                {
                    IntPtr device = VulkanStandIns.PickDevice(instance, null);
                    if (device != IntPtr.Zero)
                    {
                        card = ReadName(device);
                        level = Level(device);
                        if (level != null)
                            bigHeap = HoldsBigHeap(device);
                    }
                }
                finally
                {
                    BrovVulkApi.vkDestroyInstance(instance, IntPtr.Zero);
                }
            }

            ArrayBufferWriter<byte> text = new ArrayBufferWriter<byte>();
            using (Utf8JsonWriter json = new Utf8JsonWriter(text))
            {
                json.WriteStartObject();
                if (card != null)
                    json.WriteString("card", card);
                if (level != null)
                    json.WriteString("level", level);
                if (bigHeap is bool holds)
                    json.WriteBoolean("bigHeap", holds);
                json.WriteEndObject();
            }

            return Encoding.UTF8.GetString(text.WrittenSpan);
        }

        private static byte* Node(byte* memory, string name, int type, byte* next)
        {
            new Span<byte>(memory, BrovVulkLayout.StructSize[name]).Clear();
            *(int*)memory = type;
            *(byte**)(memory + VkOffsets.NodePNext) = next;
            return memory;
        }

        private static bool Has(byte* node, string member) => *(uint*)(node + BrovVulkLayout.MemberOffset[member]) != 0;

        private static ref T Member<T>(byte* node, string member) where T : unmanaged => ref *(T*)(node + BrovVulkLayout.MemberOffset[member]);

        private static IntPtr CreateInstance()
        {
            if (BrovVulkProc.HostLoader == IntPtr.Zero)
                return IntPtr.Zero;

            byte* app = stackalloc byte[BrovVulkLayout.StructSize["VkApplicationInfo"]];
            Node(app, "VkApplicationInfo", BrovVulkConstants.VK_STRUCTURE_TYPE_APPLICATION_INFO, null);
            Member<uint>(app, "VkApplicationInfo.apiVersion") = VulkanStandIns.ApiVersion13;
            byte* info = stackalloc byte[BrovVulkLayout.StructSize["VkInstanceCreateInfo"]];
            Node(info, "VkInstanceCreateInfo", BrovVulkConstants.VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, null);
            Member<IntPtr>(info, "VkInstanceCreateInfo.pApplicationInfo") = (IntPtr)app;

            IntPtr instance = IntPtr.Zero;
            return BrovVulkApi.vkCreateInstance((IntPtr)info, IntPtr.Zero, (IntPtr)(&instance)) < 0 ? IntPtr.Zero : instance;
        }

        private static string ReadName(IntPtr device)
        {
            byte* properties = stackalloc byte[BrovVulkLayout.StructSize["VkPhysicalDeviceProperties"]];
            BrovVulkApi.vkGetPhysicalDeviceProperties(device, (IntPtr)properties);
            return Marshal.PtrToStringUTF8((IntPtr)(properties + BrovVulkLayout.MemberOffset["VkPhysicalDeviceProperties.deviceName"])) ?? string.Empty;
        }

        private static string? Level(IntPtr device)
        {
            byte* maintenance6 = stackalloc byte[BrovVulkLayout.StructSize["VkPhysicalDeviceMaintenance6Features"]];
            byte* maintenance5 = stackalloc byte[BrovVulkLayout.StructSize["VkPhysicalDeviceMaintenance5Features"]];
            byte* robustness = stackalloc byte[BrovVulkLayout.StructSize["VkPhysicalDeviceRobustness2FeaturesKHR"]];
            byte* vulkan12 = stackalloc byte[BrovVulkLayout.StructSize["VkPhysicalDeviceVulkan12Features"]];
            byte* vulkan11 = stackalloc byte[BrovVulkLayout.StructSize["VkPhysicalDeviceVulkan11Features"]];
            byte* features2 = stackalloc byte[BrovVulkLayout.StructSize["VkPhysicalDeviceFeatures2"]];
            Node(maintenance6, "VkPhysicalDeviceMaintenance6Features", BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_6_FEATURES, null);
            Node(maintenance5, "VkPhysicalDeviceMaintenance5Features", BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_5_FEATURES, maintenance6);
            Node(robustness, "VkPhysicalDeviceRobustness2FeaturesKHR", BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_FEATURES_KHR, maintenance5);
            Node(vulkan12, "VkPhysicalDeviceVulkan12Features", BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES, robustness);
            Node(vulkan11, "VkPhysicalDeviceVulkan11Features", BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES, vulkan12);
            Node(features2, "VkPhysicalDeviceFeatures2", BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2, vulkan11);
            BrovVulkApi.vkGetPhysicalDeviceFeatures2(device, (IntPtr)features2);
            VulkanStandIns.Advertise2(device, (IntPtr)features2);

            if (!Has(vulkan12, "VkPhysicalDeviceVulkan12Features.samplerMirrorClampToEdge") || !Has(vulkan11, "VkPhysicalDeviceVulkan11Features.shaderDrawParameters") ||
                !Has(robustness, "VkPhysicalDeviceRobustness2FeaturesKHR.robustBufferAccess2") || !Has(robustness, "VkPhysicalDeviceRobustness2FeaturesKHR.robustImageAccess2") ||
                !Has(robustness, "VkPhysicalDeviceRobustness2FeaturesKHR.nullDescriptor") || !Has(maintenance5, "VkPhysicalDeviceMaintenance5Features.maintenance5") ||
                !Has(maintenance6, "VkPhysicalDeviceMaintenance6Features.maintenance6") || !Offers(device, "VK_KHR_push_descriptor"))
                return null;

            byte* vulkan12Properties = stackalloc byte[BrovVulkLayout.StructSize["VkPhysicalDeviceVulkan12Properties"]];
            byte* properties2 = stackalloc byte[BrovVulkLayout.StructSize["VkPhysicalDeviceProperties2"]];
            Node(vulkan12Properties, "VkPhysicalDeviceVulkan12Properties", BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_PROPERTIES, null);
            Node(properties2, "VkPhysicalDeviceProperties2", BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, vulkan12Properties);
            BrovVulkApi.vkGetPhysicalDeviceProperties2(device, (IntPtr)properties2);
            byte* properties = properties2 + BrovVulkLayout.MemberOffset["VkPhysicalDeviceProperties2.properties"];
            VulkanStandIns.Properties(device, (IntPtr)properties);

            byte* features = features2 + BrovVulkLayout.MemberOffset["VkPhysicalDeviceFeatures2.features"];
            byte* limits = properties + BrovVulkLayout.MemberOffset["VkPhysicalDeviceProperties.limits"];
            bool level111 = Has(features, "VkPhysicalDeviceFeatures.logicOp") && Has(features, "VkPhysicalDeviceFeatures.vertexPipelineStoresAndAtomics") &&
                Member<uint>(limits, "VkPhysicalDeviceLimits.maxPerStageDescriptorStorageBuffers") >= UavSlots &&
                Member<uint>(limits, "VkPhysicalDeviceLimits.maxPerStageDescriptorStorageImages") >= UavSlots;
            byte* sparse = properties + BrovVulkLayout.MemberOffset["VkPhysicalDeviceProperties.sparseProperties"];
            bool tiled = Has(features, "VkPhysicalDeviceFeatures.sparseBinding") && Has(features, "VkPhysicalDeviceFeatures.sparseResidencyAliased") &&
                Has(features, "VkPhysicalDeviceFeatures.sparseResidencyBuffer") && Has(features, "VkPhysicalDeviceFeatures.sparseResidencyImage2D") &&
                Has(features, "VkPhysicalDeviceFeatures.shaderResourceResidency") && Has(features, "VkPhysicalDeviceFeatures.shaderResourceMinLod") &&
                Has(sparse, "VkPhysicalDeviceSparseProperties.residencyStandard2DBlockShape") && !Has(sparse, "VkPhysicalDeviceSparseProperties.residencyAlignedMipSize") &&
                Has(sparse, "VkPhysicalDeviceSparseProperties.residencyNonResidentStrict") &&
                Has(vulkan12Properties, "VkPhysicalDeviceVulkan12Properties.filterMinmaxSingleComponentFormats") && HasSparseQueue(device);
            return level111 && tiled && LoadsTypedFormats(device) ? "12_0" : "11_0";
        }

        private static bool Offers(IntPtr device, string extension) =>
            VulkanStandIns.Gaps(device).HostExtensions.ContainsKey(extension) || VulkanStandIns.AdvertisesExtension(device, extension);

        private static bool HasSparseQueue(IntPtr device)
        {
            int size = BrovVulkLayout.StructSize["VkQueueFamilyProperties"];
            uint count = MaxQueueFamilies;
            byte* families = stackalloc byte[MaxQueueFamilies * size];
            BrovVulkApi.vkGetPhysicalDeviceQueueFamilyProperties(device, (IntPtr)(&count), (IntPtr)families);
            for (uint i = 0; i < count; i++)
            {
                if ((Member<uint>(families + i * size, "VkQueueFamilyProperties.queueFlags") & BrovVulkConstants.VK_QUEUE_SPARSE_BINDING_BIT) != 0)
                    return true;
            }

            return false;
        }

        private static bool LoadsTypedFormats(IntPtr device)
        {
            const ulong needed = BrovVulkConstants.VK_FORMAT_FEATURE_2_STORAGE_IMAGE_BIT | ReadWithoutFormat;
            byte* features3 = stackalloc byte[BrovVulkLayout.StructSize["VkFormatProperties3"]];
            byte* properties2 = stackalloc byte[BrovVulkLayout.StructSize["VkFormatProperties2"]];
            foreach (int format in TypedLoadFormats)
            {
                Node(features3, "VkFormatProperties3", BrovVulkConstants.VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_3, null);
                Node(properties2, "VkFormatProperties2", BrovVulkConstants.VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_2, features3);
                BrovVulkApi.vkGetPhysicalDeviceFormatProperties2(device, format, (IntPtr)properties2);
                if ((Member<ulong>(features3, "VkFormatProperties3.optimalTilingFeatures") & needed) != needed)
                    return false;
            }

            return true;
        }

        // No limit of Vulkan tells whether a pool of that size can be made, so one is made. Null where the host cannot be asked this way.
        private static bool? HoldsBigHeap(IntPtr physicalDevice)
        {
            if (!VulkanStandIns.Gaps(physicalDevice).HostExtensions.ContainsKey(MutableDescriptors))
                return null;

            byte* mutable = stackalloc byte[BrovVulkLayout.StructSize["VkPhysicalDeviceMutableDescriptorTypeFeaturesEXT"]];
            byte* vulkan12 = stackalloc byte[BrovVulkLayout.StructSize["VkPhysicalDeviceVulkan12Features"]];
            byte* features2 = stackalloc byte[BrovVulkLayout.StructSize["VkPhysicalDeviceFeatures2"]];
            Node(mutable, "VkPhysicalDeviceMutableDescriptorTypeFeaturesEXT", BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MUTABLE_DESCRIPTOR_TYPE_FEATURES_EXT, null);
            Node(vulkan12, "VkPhysicalDeviceVulkan12Features", BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES, mutable);
            Node(features2, "VkPhysicalDeviceFeatures2", BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2, vulkan12);
            BrovVulkApi.vkGetPhysicalDeviceFeatures2(physicalDevice, (IntPtr)features2);

            float priority = 1;
            byte* queue = stackalloc byte[BrovVulkLayout.StructSize["VkDeviceQueueCreateInfo"]];
            Node(queue, "VkDeviceQueueCreateInfo", BrovVulkConstants.VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, null);
            Member<uint>(queue, "VkDeviceQueueCreateInfo.queueCount") = 1;
            Member<IntPtr>(queue, "VkDeviceQueueCreateInfo.pQueuePriorities") = (IntPtr)(&priority);

            byte* deviceInfo = stackalloc byte[BrovVulkLayout.StructSize["VkDeviceCreateInfo"]];
            Node(deviceInfo, "VkDeviceCreateInfo", BrovVulkConstants.VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, features2);
            Member<uint>(deviceInfo, "VkDeviceCreateInfo.queueCreateInfoCount") = 1;
            Member<IntPtr>(deviceInfo, "VkDeviceCreateInfo.pQueueCreateInfos") = (IntPtr)queue;
            IntPtr name = Marshal.StringToCoTaskMemUTF8(MutableDescriptors);
            Member<uint>(deviceInfo, "VkDeviceCreateInfo.enabledExtensionCount") = 1;
            Member<IntPtr>(deviceInfo, "VkDeviceCreateInfo.ppEnabledExtensionNames") = (IntPtr)(&name);

            IntPtr device = IntPtr.Zero;
            try
            {
                if (BrovVulkApi.vkCreateDevice(physicalDevice, (IntPtr)deviceInfo, IntPtr.Zero, (IntPtr)(&device)) < 0)
                    return null;

                // The guest's Vulkan library asks a second time with one type named.
                int made = CreateHeapPool(device, false);
                return (made == BrovVulkConstants.VK_ERROR_FRAGMENTATION ? CreateHeapPool(device, true) : made) >= 0;
            }
            finally
            {
                Marshal.FreeCoTaskMem(name);
                if (device != IntPtr.Zero)
                    BrovVulkApi.vkDestroyDevice(device, IntPtr.Zero);
            }
        }

        private static int CreateHeapPool(IntPtr device, bool nameOneType)
        {
            int type = BrovVulkConstants.VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE;
            byte* list = stackalloc byte[BrovVulkLayout.StructSize["VkMutableDescriptorTypeListEXT"]];
            Member<uint>(list, "VkMutableDescriptorTypeListEXT.descriptorTypeCount") = 1;
            Member<IntPtr>(list, "VkMutableDescriptorTypeListEXT.pDescriptorTypes") = (IntPtr)(&type);
            byte* types = stackalloc byte[BrovVulkLayout.StructSize["VkMutableDescriptorTypeCreateInfoEXT"]];
            Node(types, "VkMutableDescriptorTypeCreateInfoEXT", BrovVulkConstants.VK_STRUCTURE_TYPE_MUTABLE_DESCRIPTOR_TYPE_CREATE_INFO_EXT, null);
            Member<uint>(types, "VkMutableDescriptorTypeCreateInfoEXT.mutableDescriptorTypeListCount") = 1;
            Member<IntPtr>(types, "VkMutableDescriptorTypeCreateInfoEXT.pMutableDescriptorTypeLists") = (IntPtr)list;

            byte* size = stackalloc byte[BrovVulkLayout.StructSize["VkDescriptorPoolSize"]];
            Member<int>(size, "VkDescriptorPoolSize.type") = BrovVulkConstants.VK_DESCRIPTOR_TYPE_MUTABLE_EXT;
            Member<uint>(size, "VkDescriptorPoolSize.descriptorCount") = HeapDescriptors;
            byte* info = stackalloc byte[BrovVulkLayout.StructSize["VkDescriptorPoolCreateInfo"]];
            Node(info, "VkDescriptorPoolCreateInfo", BrovVulkConstants.VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, nameOneType ? types : null);
            Member<int>(info, "VkDescriptorPoolCreateInfo.flags") = BrovVulkConstants.VK_DESCRIPTOR_POOL_CREATE_UPDATE_AFTER_BIND_BIT;
            Member<uint>(info, "VkDescriptorPoolCreateInfo.maxSets") = 1;
            Member<uint>(info, "VkDescriptorPoolCreateInfo.poolSizeCount") = 1;
            Member<IntPtr>(info, "VkDescriptorPoolCreateInfo.pPoolSizes") = (IntPtr)size;

            ulong pool = 0;
            int result = BrovVulkApi.vkCreateDescriptorPool(device, (IntPtr)info, IntPtr.Zero, (IntPtr)(&pool));
            if (result >= 0)
                BrovVulkApi.vkDestroyDescriptorPool(device, (IntPtr)pool, IntPtr.Zero);
            return result;
        }
    }
}
