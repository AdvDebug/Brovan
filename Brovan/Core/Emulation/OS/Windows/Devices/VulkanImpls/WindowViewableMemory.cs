using System;
using System.Runtime.InteropServices;
using System.Threading;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal enum ViewableMemoryTest : byte { NotRun, Passed, Failed }

    /// <summary>
    /// Host-visible coherent memory made as an Android hardware buffer and imported into Vulkan, so the backend can show
    /// its dma-buf behind the guest's mapped range and guest stores land in GPU memory with no mirror.
    /// </summary>
    internal static unsafe class WindowViewableMemory
    {
        private const string HardwareBufferExtension = "VK_ANDROID_external_memory_android_hardware_buffer";
        private const string ForeignQueueExtension = "VK_EXT_queue_family_foreign";
        private const ulong PageMask = BrovVulkGenMemory.PageMask;
        private const uint QueueFamilyIgnored = uint.MaxValue;
        private const ulong FenceTimeoutNs = 1_000_000_000;
        internal const uint AnyGuestType = uint.MaxValue;

        private const uint HostVisible = (uint)BrovVulkConstants.VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT;
        private const uint HostCoherent = (uint)BrovVulkConstants.VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
        private const uint HostCached = (uint)BrovVulkConstants.VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
        private const uint TransferQueues =
            (uint)(BrovVulkConstants.VK_QUEUE_GRAPHICS_BIT | BrovVulkConstants.VK_QUEUE_COMPUTE_BIT | BrovVulkConstants.VK_QUEUE_TRANSFER_BIT);
        private const uint EveryCoreBufferUsage = (uint)(BrovVulkConstants.VK_BUFFER_USAGE_TRANSFER_SRC_BIT | BrovVulkConstants.VK_BUFFER_USAGE_TRANSFER_DST_BIT
            | BrovVulkConstants.VK_BUFFER_USAGE_UNIFORM_TEXEL_BUFFER_BIT | BrovVulkConstants.VK_BUFFER_USAGE_STORAGE_TEXEL_BUFFER_BIT
            | BrovVulkConstants.VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT | BrovVulkConstants.VK_BUFFER_USAGE_STORAGE_BUFFER_BIT
            | BrovVulkConstants.VK_BUFFER_USAGE_INDEX_BUFFER_BIT | BrovVulkConstants.VK_BUFFER_USAGE_VERTEX_BUFFER_BIT
            | BrovVulkConstants.VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT);
        private const uint ColorImageUsage = (uint)(BrovVulkConstants.VK_IMAGE_USAGE_TRANSFER_SRC_BIT | BrovVulkConstants.VK_IMAGE_USAGE_TRANSFER_DST_BIT
            | BrovVulkConstants.VK_IMAGE_USAGE_SAMPLED_BIT | BrovVulkConstants.VK_IMAGE_USAGE_STORAGE_BIT | BrovVulkConstants.VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT);
        private const uint DepthImageUsage = (uint)(BrovVulkConstants.VK_IMAGE_USAGE_SAMPLED_BIT | BrovVulkConstants.VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT);
        private const uint TransferImageUsage = (uint)(BrovVulkConstants.VK_IMAGE_USAGE_TRANSFER_SRC_BIT | BrovVulkConstants.VK_IMAGE_USAGE_TRANSFER_DST_BIT);

        private const uint TestExtent = 256;
        private const ulong TestImageBytes = TestExtent * TestExtent * 4;
        private const ulong TestDestination = 1 << 19;
        private const ulong TestImageAt = 1 << 20;
        private const ulong TestBytes = 2 << 20;

        private static readonly int AllocateNext = BrovVulkLayout.MemberOffset["VkMemoryAllocateInfo.pNext"];
        private static readonly int AllocateSize = BrovVulkLayout.MemberOffset["VkMemoryAllocateInfo.allocationSize"];
        private static readonly int AllocateType = BrovVulkLayout.MemberOffset["VkMemoryAllocateInfo.memoryTypeIndex"];
        private static readonly int AllocateInfoSize = BrovVulkLayout.StructSize["VkMemoryAllocateInfo"];
        private static readonly int ImportSize = BrovVulkLayout.StructSize["VkImportAndroidHardwareBufferInfoANDROID"];
        private static readonly int ImportNext = BrovVulkLayout.MemberOffset["VkImportAndroidHardwareBufferInfoANDROID.pNext"];
        private static readonly int ImportBuffer = BrovVulkLayout.MemberOffset["VkImportAndroidHardwareBufferInfoANDROID.buffer"];
        private static readonly int PropertiesSize = BrovVulkLayout.StructSize["VkAndroidHardwareBufferPropertiesANDROID"];
        private static readonly int PropertiesAllocationSize = BrovVulkLayout.MemberOffset["VkAndroidHardwareBufferPropertiesANDROID.allocationSize"];
        private static readonly int PropertiesTypeBits = BrovVulkLayout.MemberOffset["VkAndroidHardwareBufferPropertiesANDROID.memoryTypeBits"];
        private static readonly int RequirementsSize = BrovVulkLayout.StructSize["VkMemoryRequirements"];
        private static readonly int RequirementsBytes = BrovVulkLayout.MemberOffset["VkMemoryRequirements.size"];
        private static readonly int RequirementsAlignment = BrovVulkLayout.MemberOffset["VkMemoryRequirements.alignment"];
        private static readonly int RequirementsTypeBits = BrovVulkLayout.MemberOffset["VkMemoryRequirements.memoryTypeBits"];

        private static readonly IntPtr HardwareBufferExtensionName = Marshal.StringToHGlobalAnsi(HardwareBufferExtension);
        private static readonly IntPtr ForeignQueueExtensionName = Marshal.StringToHGlobalAnsi(ForeignQueueExtension);
        private static readonly IntPtr PropertiesProcName = Marshal.StringToHGlobalAnsi("vkGetAndroidHardwareBufferPropertiesANDROID");
        private static readonly bool Disabled =
            string.Equals(Environment.GetEnvironmentVariable("BROVVULK_NO_WINDOW_MEMORY"), "1", StringComparison.Ordinal);

        /// <summary>The hardware buffer, its fd and the host mapping the backend adopts. The backend disposes it.</summary>
        internal sealed class Home : IDisposable
        {
            internal readonly IntPtr Buffer;
            internal readonly IntPtr Pointer;
            internal readonly ulong Size;
            internal readonly SafeFileHandle File;
            private int _disposed;

            private Home(IntPtr buffer, IntPtr pointer, ulong size, SafeFileHandle file)
            {
                Buffer = buffer;
                Pointer = pointer;
                Size = size;
                File = file;
            }

            internal static Home? TryCreate(ulong size)
            {
                if (size == 0 || size > uint.MaxValue || (size & PageMask) != 0
                    || !Android.AndroidNative.TryAllocateDataBuffer((uint)size, out IntPtr buffer, out int fd))
                    return null;

                SafeFileHandle file = new SafeFileHandle((IntPtr)fd, ownsHandle: true);
                if (!Android.AndroidNative.TryMapShared(fd, size, out IntPtr pointer))
                {
                    file.Dispose();
                    Android.AndroidNative.HardwareBufferRelease(buffer);
                    return null;
                }

                return new Home(buffer, pointer, size, file);
            }

            public void Dispose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0)
                    return;
                Android.AndroidNative.Unmap(Pointer, (nuint)Size);
                File.Dispose();
                Android.AndroidNative.HardwareBufferRelease(Buffer);
            }
        }

        /// <summary>Self-test objects a copy may still use. They go when the device does.</summary>
        internal sealed class SelfTestObjects
        {
            internal IntPtr Memory, Source, Destination, Image, Pool, Fence;
            internal Home? Home;

            internal void Release(IntPtr device)
            {
                IntPtr fence = Fence;
                int waited = fence != IntPtr.Zero ? (int)BrovVulkApi.vkWaitForFences(device, 1, (IntPtr)(&fence), 1, FenceTimeoutNs) : 0;
                if (waited == BrovVulkConstants.VK_TIMEOUT)
                {
                    Utils.LogError("[BrovVulk] the GPU memory self-test copy is still running at device destroy, its objects stay.");
                }
                else
                {
                    if (Fence != IntPtr.Zero)
                        BrovVulkApi.vkDestroyFence(device, Fence, IntPtr.Zero);
                    if (Pool != IntPtr.Zero)
                        BrovVulkApi.vkDestroyCommandPool(device, Pool, IntPtr.Zero);
                    if (Image != IntPtr.Zero)
                        BrovVulkApi.vkDestroyImage(device, Image, IntPtr.Zero);
                    if (Destination != IntPtr.Zero)
                        BrovVulkApi.vkDestroyBuffer(device, Destination, IntPtr.Zero);
                    if (Source != IntPtr.Zero)
                        BrovVulkApi.vkDestroyBuffer(device, Source, IntPtr.Zero);
                    if (Memory != IntPtr.Zero)
                        BrovVulkApi.vkFreeMemory(device, Memory, IntPtr.Zero);
                }
                // Vulkan holds its own reference to an imported buffer.
                Home?.Dispose();
            }
        }

        internal static bool Wanted(IGuestMemory inst, IntPtr physicalDevice)
        {
            bool wanted = !Disabled && Android.AndroidHost.IsActive && inst.ViewsAdoptedFiles;
            if (wanted)
            {
                VulkanStandIns.DeviceGaps gaps = VulkanStandIns.Gaps(physicalDevice);
                wanted = gaps.ViewableMemory != ViewableMemoryTest.Failed && gaps.HostExtensions.ContainsKey(HardwareBufferExtension)
                    && gaps.HostExtensions.ContainsKey(ForeignQueueExtension);
            }
            if (!wanted)
                BrovVulkGenMemory.ImportStats.Record(BrovVulkGenMemory.ImportOutcome.ViewableUnavailable, 0);
            return wanted;
        }

        internal static void Enable(GenState st, IntPtr createInfo)
        {
            VulkanStandIns.EnsureExtension(st, createInfo, HardwareBufferExtensionName, HardwareBufferExtension);
            VulkanStandIns.EnsureExtension(st, createInfo, ForeignQueueExtensionName, ForeignQueueExtension);
        }

        // The driver refused a device with the extensions and accepted it without them, so later devices skip them.
        internal static void Refuse(IntPtr physicalDevice)
        {
            VulkanStandIns.Gaps(physicalDevice).ViewableMemory = ViewableMemoryTest.Failed;
            BrovVulkGenMemory.ImportStats.Record(BrovVulkGenMemory.ImportOutcome.ViewableDeviceRefused, 0);
        }

        internal static void Prepare(GenState st, IntPtr physicalDevice, IntPtr device, IntPtr createInfo)
        {
            IntPtr properties = BrovVulkApi.vkGetDeviceProcAddr(device, PropertiesProcName);
            if (properties == IntPtr.Zero)
            {
                BrovVulkGenMemory.ImportStats.Record(BrovVulkGenMemory.ImportOutcome.ViewableProcAddrMissing, 0);
                return;
            }

            VulkanStandIns.DeviceGaps gaps = VulkanStandIns.Gaps(physicalDevice);
            if (gaps.ViewableMemory == ViewableMemoryTest.NotRun)
            {
                gaps.ViewableHostTypes = SampleHostTypes(device, gaps.MemoryTypeFlags.Length);
                bool passed = SelfTest(st, device, properties, createInfo, gaps, out bool lasting, out string failure);
                if (passed || lasting)
                    gaps.ViewableMemory = passed ? ViewableMemoryTest.Passed : ViewableMemoryTest.Failed;
                if (!passed)
                    Utils.LogError($"[BrovVulk] GPU memory stays mirrored on this device: {failure}.");
            }

            if (gaps.ViewableMemory != ViewableMemoryTest.Passed)
            {
                BrovVulkGenMemory.ImportStats.Record(BrovVulkGenMemory.ImportOutcome.ViewableSelfTestFailed, 0);
                return;
            }

            st.SetViewableDevice(device, properties);
            BrovVulkGenMemory.ImportStats.Record(BrovVulkGenMemory.ImportOutcome.ViewableDeviceReady, 0);
        }

        internal static void ReleaseDevice(GenState st, IntPtr device)
        {
            if (st.TryTakeViewableSelfTest(device, out SelfTestObjects? kept))
                kept.Release(device);
        }

        // False leaves the allocate info as it was and nothing allocated.
        internal static bool TryAllocate(GenState st, IGuestMemory inst, IntPtr device, IntPtr allocateInfo, uint guestType, ulong bounceSize,
            out IntPtr memory, out IntPtr storage, out uint hostType)
        {
            memory = IntPtr.Zero;
            storage = IntPtr.Zero;
            hostType = 0;
            if (!st.TryGetViewableDevice(device, out IntPtr properties) || !inst.ViewsAdoptedFiles)
                return false;

            uint flags = st.MemoryTypeFlagsOf(device, guestType);
            if ((flags & (HostVisible | HostCoherent)) != (HostVisible | HostCoherent) || (flags & HostCached) != 0)
                return false;

            if (st.ViewableStorageCount >= MemoryBudget.WindowViewableAllocations)
            {
                BrovVulkGenMemory.ImportStats.Record(BrovVulkGenMemory.ImportOutcome.ViewableOverBudget, bounceSize);
                return false;
            }

            Home? home = Home.TryCreate(bounceSize);
            if (home == null)
            {
                BrovVulkGenMemory.ImportStats.Record(BrovVulkGenMemory.ImportOutcome.ViewableBufferFailed, bounceSize);
                return false;
            }

            VulkanStandIns.DeviceGaps? gaps = st.DeviceGapsOf(device);
            if (gaps == null || !TryImport(device, properties, home.Buffer, gaps, guestType, allocateInfo, out memory, out hostType))
            {
                home.Dispose();
                BrovVulkGenMemory.ImportStats.Record(BrovVulkGenMemory.ImportOutcome.ViewableImportFailed, bounceSize);
                return false;
            }

            storage = inst.AdoptViewableStorage(home.Pointer, home.Size, home, home.File);
            if (storage == IntPtr.Zero)
            {
                BrovVulkApi.vkFreeMemory(device, memory, IntPtr.Zero);
                memory = IntPtr.Zero;
                home.Dispose();
                BrovVulkGenMemory.ImportStats.Record(BrovVulkGenMemory.ImportOutcome.ViewableAdoptFailed, bounceSize);
                return false;
            }

            // The backend keeps its own descriptor of the file.
            home.File.Dispose();
            BrovVulkGenMemory.ImportStats.Record(BrovVulkGenMemory.ImportOutcome.ViewableAllocated, bounceSize);
            return true;
        }

        // The guest's chain stays after the import node.
        private static bool TryImport(IntPtr device, IntPtr properties, IntPtr buffer, VulkanStandIns.DeviceGaps gaps, uint guestType,
            IntPtr allocateInfo, out IntPtr memory, out uint hostType)
        {
            memory = IntPtr.Zero;
            if (!TryQueryBuffer(device, properties, buffer, gaps, guestType, out ulong allocationSize, out hostType))
                return false;

            byte* import = stackalloc byte[ImportSize];
            new Span<byte>(import, ImportSize).Clear();
            *(int*)import = BrovVulkConstants.VK_STRUCTURE_TYPE_IMPORT_ANDROID_HARDWARE_BUFFER_INFO_ANDROID;
            *(IntPtr*)(import + ImportNext) = *(IntPtr*)(allocateInfo + AllocateNext);
            *(IntPtr*)(import + ImportBuffer) = buffer;

            IntPtr savedNext = *(IntPtr*)(allocateInfo + AllocateNext);
            ulong savedSize = *(ulong*)(allocateInfo + AllocateSize);
            uint savedType = *(uint*)(allocateInfo + AllocateType);
            *(IntPtr*)(allocateInfo + AllocateNext) = (IntPtr)import;
            *(ulong*)(allocateInfo + AllocateSize) = allocationSize;
            *(uint*)(allocateInfo + AllocateType) = hostType;
            IntPtr made = IntPtr.Zero;
            int rr = BrovVulkApi.vkAllocateMemory(device, allocateInfo, IntPtr.Zero, (IntPtr)(&made));
            *(IntPtr*)(allocateInfo + AllocateNext) = savedNext;
            *(ulong*)(allocateInfo + AllocateSize) = savedSize;
            *(uint*)(allocateInfo + AllocateType) = savedType;
            if (rr < 0 || made == IntPtr.Zero)
                return false;
            memory = made;
            return true;
        }

        // The guest's own type when the buffer allows it, else a host-visible type that every sampled resource taking the
        // guest's type also takes. The bind checks refuse a resource the sample missed.
        private static bool TryQueryBuffer(IntPtr device, IntPtr properties, IntPtr buffer, VulkanStandIns.DeviceGaps gaps, uint guestType,
            out ulong allocationSize, out uint hostType)
        {
            allocationSize = 0;
            hostType = uint.MaxValue;
            byte* props = stackalloc byte[PropertiesSize];
            new Span<byte>(props, PropertiesSize).Clear();
            *(int*)props = BrovVulkConstants.VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_PROPERTIES_ANDROID;
            var query = (delegate* unmanaged<IntPtr, IntPtr, IntPtr, int>)properties;
            if (query(device, buffer, (IntPtr)props) < 0)
                return false;

            allocationSize = *(ulong*)(props + PropertiesAllocationSize);
            uint bits = *(uint*)(props + PropertiesTypeBits);
            uint[] flags = gaps.MemoryTypeFlags;
            if (allocationSize == 0)
                return false;
            if (guestType < 32 && guestType < flags.Length && (bits & (1u << (int)guestType)) != 0)
            {
                hostType = guestType;
                return true;
            }

            uint allowed = guestType == AnyGuestType ? uint.MaxValue
                : guestType < gaps.ViewableHostTypes.Length ? gaps.ViewableHostTypes[guestType] : 0;
            for (int type = 0; type < flags.Length && type < 32; type++)
            {
                if ((bits & allowed & (1u << type)) != 0 && (flags[type] & HostVisible) != 0)
                {
                    hostType = (uint)type;
                    return true;
                }
            }
            return false;
        }

        private static uint[] SampleHostTypes(IntPtr device, int typeCount)
        {
            uint[] allowed = new uint[Math.Min(typeCount, 32)];
            Array.Fill(allowed, uint.MaxValue);
            Span<uint> samples = stackalloc uint[3];
            int sampled = 0;
            IntPtr buffer = CreateBuffer(device, 1 << 16, EveryCoreBufferUsage);
            if (buffer != IntPtr.Zero)
            {
                samples[sampled++] = Requirements(device, buffer, IntPtr.Zero, out _, out _);
                BrovVulkApi.vkDestroyBuffer(device, buffer, IntPtr.Zero);
            }
            SampleImage(BrovVulkConstants.VK_FORMAT_R8G8B8A8_UNORM, ColorImageUsage, samples, ref sampled);
            SampleImage(BrovVulkConstants.VK_FORMAT_D16_UNORM, DepthImageUsage, samples, ref sampled);

            void SampleImage(int format, uint usage, Span<uint> into, ref int at)
            {
                IntPtr image = CreateImage(device, format, usage);
                if (image == IntPtr.Zero)
                    return;
                into[at++] = Requirements(device, IntPtr.Zero, image, out _, out _);
                BrovVulkApi.vkDestroyImage(device, image, IntPtr.Zero);
            }

            if (sampled == 0)
                return Array.Empty<uint>();
            for (int guest = 0; guest < allowed.Length; guest++)
            {
                foreach (uint bits in samples[..sampled])
                {
                    if ((bits & (1u << guest)) != 0)
                        allowed[guest] &= bits;
                }
            }
            return allowed;
        }

        // A buffer and an optimal image made without external info, bound into an imported buffer, written through a
        // second mapping of its fd: the driver must accept the binds and see the stores with no cache maintenance.
        private static bool SelfTest(GenState st, IntPtr device, IntPtr properties, IntPtr createInfo, VulkanStandIns.DeviceGaps gaps,
            out bool lasting, out string failure)
        {
            failure = "";
            lasting = false;
            uint family = FirstQueueFamily(createInfo, gaps.QueueFamilies);
            if (family == uint.MaxValue)
            {
                failure = "the device has no queue that can copy";
                return false;
            }

            Home? home = Home.TryCreate(TestBytes);
            if (home == null)
            {
                failure = "no hardware buffer";
                return false;
            }

            SelfTestObjects objects = new SelfTestObjects { Home = home };
            bool inFlight = false;
            try
            {
                byte* allocate = stackalloc byte[AllocateInfoSize];
                new Span<byte>(allocate, AllocateInfoSize).Clear();
                *(int*)allocate = BrovVulkConstants.VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
                if (!TryImport(device, properties, home.Buffer, gaps, AnyGuestType, (IntPtr)allocate, out objects.Memory, out uint hostType))
                {
                    lasting = true;
                    failure = "the import failed";
                    return false;
                }

                objects.Source = CreateBuffer(device, TestImageBytes, EveryCoreBufferUsage);
                objects.Destination = CreateBuffer(device, TestImageBytes, EveryCoreBufferUsage);
                objects.Image = CreateImage(device, BrovVulkConstants.VK_FORMAT_R8G8B8A8_UNORM, TransferImageUsage);
                if (objects.Source == IntPtr.Zero || objects.Destination == IntPtr.Zero || objects.Image == IntPtr.Zero)
                {
                    failure = "a test object could not be made";
                    return false;
                }

                uint bit = 1u << (int)hostType;
                uint bufferBits = Requirements(device, objects.Source, IntPtr.Zero, out _, out _);
                uint imageBits = Requirements(device, IntPtr.Zero, objects.Image, out ulong imageSize, out ulong imageAlignment);
                if ((bufferBits & bit) == 0 || (imageBits & bit) == 0 || imageAlignment > TestImageAt || imageSize > TestBytes - TestImageAt
                    || BrovVulkApi.vkBindBufferMemory(device, objects.Source, objects.Memory, 0) < 0
                    || BrovVulkApi.vkBindBufferMemory(device, objects.Destination, objects.Memory, TestDestination) < 0
                    || BrovVulkApi.vkBindImageMemory(device, objects.Image, objects.Memory, TestImageAt) < 0)
                {
                    lasting = true;
                    failure = "the driver refused a bind into imported memory";
                    return false;
                }

                byte* view = (byte*)home.Pointer;
                for (ulong i = 0; i < TestImageBytes; i++)
                    view[i] = (byte)(i * 13 + 1);
                new Span<byte>(view + TestDestination, (int)TestImageBytes).Clear();

                if (!TryMakeQueue(device, family, out IntPtr queue, out objects.Pool, out IntPtr commands, out objects.Fence))
                {
                    failure = "the test queue could not be made";
                    return false;
                }

                int ran = RecordAndRun(device, queue, commands, objects);
                inFlight = ran == BrovVulkConstants.VK_TIMEOUT;
                if (ran != 0)
                {
                    failure = inFlight ? "the test copy did not finish in time"
                        : ran == BrovVulkConstants.VK_ERROR_DEVICE_LOST ? "the device was lost" : "the test copy could not run";
                    return false;
                }

                lasting = true;
                for (ulong i = 0; i < TestImageBytes; i++)
                {
                    if (view[TestDestination + i] != (byte)(i * 13 + 1))
                    {
                        failure = $"a store through the second mapping did not reach the GPU (byte {i})";
                        return false;
                    }
                }

                for (ulong i = 0; i < TestImageBytes; i++)
                {
                    if (view[i] != 0x5A)
                    {
                        failure = $"a GPU write did not reach the second mapping (byte {i})";
                        return false;
                    }
                }
                return true;
            }
            finally
            {
                if (inFlight)
                    st.KeepViewableSelfTest(device, objects);
                else
                    objects.Release(device);
            }
        }

        private static uint FirstQueueFamily(IntPtr createInfo, uint[] familyFlags)
        {
            uint count = *(uint*)(createInfo + BrovVulkLayout.MemberOffset["VkDeviceCreateInfo.queueCreateInfoCount"]);
            IntPtr queues = *(IntPtr*)(createInfo + BrovVulkLayout.MemberOffset["VkDeviceCreateInfo.pQueueCreateInfos"]);
            int stride = BrovVulkLayout.StructSize["VkDeviceQueueCreateInfo"];
            for (uint k = 0; queues != IntPtr.Zero && k < count; k++)
            {
                IntPtr info = queues + (int)(k * stride);
                uint family = *(uint*)(info + BrovVulkLayout.MemberOffset["VkDeviceQueueCreateInfo.queueFamilyIndex"]);
                if (*(uint*)(info + BrovVulkLayout.MemberOffset["VkDeviceQueueCreateInfo.flags"]) == 0
                    && *(uint*)(info + BrovVulkLayout.MemberOffset["VkDeviceQueueCreateInfo.queueCount"]) != 0
                    && family < familyFlags.Length && (familyFlags[family] & TransferQueues) != 0)
                    return family;
            }
            return uint.MaxValue;
        }

        private static uint Requirements(IntPtr device, IntPtr buffer, IntPtr image, out ulong size, out ulong alignment)
        {
            byte* requirements = stackalloc byte[RequirementsSize];
            new Span<byte>(requirements, RequirementsSize).Clear();
            if (buffer != IntPtr.Zero)
                BrovVulkApi.vkGetBufferMemoryRequirements(device, buffer, (IntPtr)requirements);
            else
                BrovVulkApi.vkGetImageMemoryRequirements(device, image, (IntPtr)requirements);
            size = *(ulong*)(requirements + RequirementsBytes);
            alignment = *(ulong*)(requirements + RequirementsAlignment);
            return *(uint*)(requirements + RequirementsTypeBits);
        }

        private static IntPtr CreateBuffer(IntPtr device, ulong size, uint usage)
        {
            int length = BrovVulkLayout.StructSize["VkBufferCreateInfo"];
            byte* info = stackalloc byte[length];
            new Span<byte>(info, length).Clear();
            *(int*)info = BrovVulkConstants.VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
            *(ulong*)(info + BrovVulkLayout.MemberOffset["VkBufferCreateInfo.size"]) = size;
            *(uint*)(info + BrovVulkLayout.MemberOffset["VkBufferCreateInfo.usage"]) = usage;
            IntPtr buffer = IntPtr.Zero;
            return BrovVulkApi.vkCreateBuffer(device, (IntPtr)info, IntPtr.Zero, (IntPtr)(&buffer)) < 0 ? IntPtr.Zero : buffer;
        }

        private static IntPtr CreateImage(IntPtr device, int format, uint usage)
        {
            int length = BrovVulkLayout.StructSize["VkImageCreateInfo"];
            byte* info = stackalloc byte[length];
            new Span<byte>(info, length).Clear();
            *(int*)info = BrovVulkConstants.VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
            *(int*)(info + BrovVulkLayout.MemberOffset["VkImageCreateInfo.imageType"]) = BrovVulkConstants.VK_IMAGE_TYPE_2D;
            *(int*)(info + BrovVulkLayout.MemberOffset["VkImageCreateInfo.format"]) = format;
            uint* extent = (uint*)(info + BrovVulkLayout.MemberOffset["VkImageCreateInfo.extent"]);
            extent[0] = TestExtent;
            extent[1] = TestExtent;
            extent[2] = 1;
            *(uint*)(info + BrovVulkLayout.MemberOffset["VkImageCreateInfo.mipLevels"]) = 1;
            *(uint*)(info + BrovVulkLayout.MemberOffset["VkImageCreateInfo.arrayLayers"]) = 1;
            *(int*)(info + BrovVulkLayout.MemberOffset["VkImageCreateInfo.samples"]) = BrovVulkConstants.VK_SAMPLE_COUNT_1_BIT;
            *(int*)(info + BrovVulkLayout.MemberOffset["VkImageCreateInfo.tiling"]) = BrovVulkConstants.VK_IMAGE_TILING_OPTIMAL;
            *(uint*)(info + BrovVulkLayout.MemberOffset["VkImageCreateInfo.usage"]) = usage;
            *(int*)(info + BrovVulkLayout.MemberOffset["VkImageCreateInfo.initialLayout"]) = BrovVulkConstants.VK_IMAGE_LAYOUT_UNDEFINED;
            IntPtr image = IntPtr.Zero;
            return BrovVulkApi.vkCreateImage(device, (IntPtr)info, IntPtr.Zero, (IntPtr)(&image)) < 0 ? IntPtr.Zero : image;
        }

        private static bool TryMakeQueue(IntPtr device, uint family, out IntPtr queue, out IntPtr pool, out IntPtr commands, out IntPtr fence)
        {
            queue = pool = commands = fence = IntPtr.Zero;
            IntPtr made = IntPtr.Zero;
            BrovVulkApi.vkGetDeviceQueue(device, family, 0, (IntPtr)(&made));
            queue = made;

            int poolLength = BrovVulkLayout.StructSize["VkCommandPoolCreateInfo"];
            byte* poolInfo = stackalloc byte[poolLength];
            new Span<byte>(poolInfo, poolLength).Clear();
            *(int*)poolInfo = BrovVulkConstants.VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
            *(uint*)(poolInfo + BrovVulkLayout.MemberOffset["VkCommandPoolCreateInfo.queueFamilyIndex"]) = family;
            made = IntPtr.Zero;
            if (queue == IntPtr.Zero || BrovVulkApi.vkCreateCommandPool(device, (IntPtr)poolInfo, IntPtr.Zero, (IntPtr)(&made)) < 0)
                return false;
            pool = made;

            int allocateLength = BrovVulkLayout.StructSize["VkCommandBufferAllocateInfo"];
            byte* allocate = stackalloc byte[allocateLength];
            new Span<byte>(allocate, allocateLength).Clear();
            *(int*)allocate = BrovVulkConstants.VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
            *(IntPtr*)(allocate + BrovVulkLayout.MemberOffset["VkCommandBufferAllocateInfo.commandPool"]) = pool;
            *(int*)(allocate + BrovVulkLayout.MemberOffset["VkCommandBufferAllocateInfo.level"]) = BrovVulkConstants.VK_COMMAND_BUFFER_LEVEL_PRIMARY;
            *(uint*)(allocate + BrovVulkLayout.MemberOffset["VkCommandBufferAllocateInfo.commandBufferCount"]) = 1;
            made = IntPtr.Zero;
            if (BrovVulkApi.vkAllocateCommandBuffers(device, (IntPtr)allocate, (IntPtr)(&made)) < 0)
                return false;
            commands = made;

            int fenceLength = BrovVulkLayout.StructSize["VkFenceCreateInfo"];
            byte* fenceInfo = stackalloc byte[fenceLength];
            new Span<byte>(fenceInfo, fenceLength).Clear();
            *(int*)fenceInfo = BrovVulkConstants.VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
            made = IntPtr.Zero;
            if (BrovVulkApi.vkCreateFence(device, (IntPtr)fenceInfo, IntPtr.Zero, (IntPtr)(&made)) < 0)
                return false;
            fence = made;
            return true;
        }

        // 0 when the copy ran, VK_TIMEOUT while it may still run, else the failing result.
        private static int RecordAndRun(IntPtr device, IntPtr queue, IntPtr commands, SelfTestObjects objects)
        {
            int beginLength = BrovVulkLayout.StructSize["VkCommandBufferBeginInfo"];
            byte* begin = stackalloc byte[beginLength];
            new Span<byte>(begin, beginLength).Clear();
            *(int*)begin = BrovVulkConstants.VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
            *(uint*)(begin + BrovVulkLayout.MemberOffset["VkCommandBufferBeginInfo.flags"]) = (uint)BrovVulkConstants.VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
            int rr = BrovVulkApi.vkBeginCommandBuffer(commands, (IntPtr)begin);
            if (rr < 0)
                return rr;

            int barrierLength = BrovVulkLayout.StructSize["VkImageMemoryBarrier"];
            byte* barrier = stackalloc byte[barrierLength];
            ImageBarrier(barrier, barrierLength, objects.Image, 0, (uint)BrovVulkConstants.VK_ACCESS_TRANSFER_WRITE_BIT,
                BrovVulkConstants.VK_IMAGE_LAYOUT_UNDEFINED, BrovVulkConstants.VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
            BrovVulkApi.vkCmdPipelineBarrier(commands, (uint)BrovVulkConstants.VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
                (uint)BrovVulkConstants.VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, IntPtr.Zero, 0, IntPtr.Zero, 1, (IntPtr)barrier);

            int copyLength = BrovVulkLayout.StructSize["VkBufferImageCopy"];
            byte* copy = stackalloc byte[copyLength];
            new Span<byte>(copy, copyLength).Clear();
            byte* layers = copy + BrovVulkLayout.MemberOffset["VkBufferImageCopy.imageSubresource"];
            *(int*)(layers + BrovVulkLayout.MemberOffset["VkImageSubresourceLayers.aspectMask"]) = BrovVulkConstants.VK_IMAGE_ASPECT_COLOR_BIT;
            *(uint*)(layers + BrovVulkLayout.MemberOffset["VkImageSubresourceLayers.layerCount"]) = 1;
            uint* extent = (uint*)(copy + BrovVulkLayout.MemberOffset["VkBufferImageCopy.imageExtent"]);
            extent[0] = TestExtent;
            extent[1] = TestExtent;
            extent[2] = 1;
            BrovVulkApi.vkCmdCopyBufferToImage(commands, objects.Source, objects.Image, BrovVulkConstants.VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, (IntPtr)copy);

            ImageBarrier(barrier, barrierLength, objects.Image, (uint)BrovVulkConstants.VK_ACCESS_TRANSFER_WRITE_BIT,
                (uint)BrovVulkConstants.VK_ACCESS_TRANSFER_READ_BIT,
                BrovVulkConstants.VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, BrovVulkConstants.VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);
            BrovVulkApi.vkCmdPipelineBarrier(commands, (uint)BrovVulkConstants.VK_PIPELINE_STAGE_TRANSFER_BIT,
                (uint)BrovVulkConstants.VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, IntPtr.Zero, 0, IntPtr.Zero, 1, (IntPtr)barrier);
            BrovVulkApi.vkCmdCopyImageToBuffer(commands, objects.Image, BrovVulkConstants.VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, objects.Destination, 1, (IntPtr)copy);
            BrovVulkApi.vkCmdFillBuffer(commands, objects.Source, 0, TestImageBytes, 0x5A5A5A5A);

            int memoryBarrierLength = BrovVulkLayout.StructSize["VkMemoryBarrier"];
            byte* toHost = stackalloc byte[memoryBarrierLength];
            new Span<byte>(toHost, memoryBarrierLength).Clear();
            *(int*)toHost = BrovVulkConstants.VK_STRUCTURE_TYPE_MEMORY_BARRIER;
            *(uint*)(toHost + BrovVulkLayout.MemberOffset["VkMemoryBarrier.srcAccessMask"]) = (uint)BrovVulkConstants.VK_ACCESS_TRANSFER_WRITE_BIT;
            *(uint*)(toHost + BrovVulkLayout.MemberOffset["VkMemoryBarrier.dstAccessMask"]) = (uint)BrovVulkConstants.VK_ACCESS_HOST_READ_BIT;
            BrovVulkApi.vkCmdPipelineBarrier(commands, (uint)BrovVulkConstants.VK_PIPELINE_STAGE_TRANSFER_BIT,
                (uint)BrovVulkConstants.VK_PIPELINE_STAGE_HOST_BIT, 0, 1, (IntPtr)toHost, 0, IntPtr.Zero, 0, IntPtr.Zero);
            rr = BrovVulkApi.vkEndCommandBuffer(commands);
            if (rr < 0)
                return rr;

            int submitLength = BrovVulkLayout.StructSize["VkSubmitInfo"];
            byte* submit = stackalloc byte[submitLength];
            new Span<byte>(submit, submitLength).Clear();
            *(int*)submit = BrovVulkConstants.VK_STRUCTURE_TYPE_SUBMIT_INFO;
            *(uint*)(submit + BrovVulkLayout.MemberOffset["VkSubmitInfo.commandBufferCount"]) = 1;
            *(IntPtr*)(submit + BrovVulkLayout.MemberOffset["VkSubmitInfo.pCommandBuffers"]) = (IntPtr)(&commands);
            rr = BrovVulkApi.vkQueueSubmit(queue, 1, (IntPtr)submit, objects.Fence);
            if (rr < 0)
                return rr;
            IntPtr waited = objects.Fence;
            return BrovVulkApi.vkWaitForFences(device, 1, (IntPtr)(&waited), 1, FenceTimeoutNs);
        }

        private static void ImageBarrier(byte* barrier, int length, IntPtr image, uint sourceAccess, uint destinationAccess, int oldLayout, int newLayout)
        {
            new Span<byte>(barrier, length).Clear();
            *(int*)barrier = BrovVulkConstants.VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
            *(uint*)(barrier + BrovVulkLayout.MemberOffset["VkImageMemoryBarrier.srcAccessMask"]) = sourceAccess;
            *(uint*)(barrier + BrovVulkLayout.MemberOffset["VkImageMemoryBarrier.dstAccessMask"]) = destinationAccess;
            *(int*)(barrier + BrovVulkLayout.MemberOffset["VkImageMemoryBarrier.oldLayout"]) = oldLayout;
            *(int*)(barrier + BrovVulkLayout.MemberOffset["VkImageMemoryBarrier.newLayout"]) = newLayout;
            *(uint*)(barrier + BrovVulkLayout.MemberOffset["VkImageMemoryBarrier.srcQueueFamilyIndex"]) = QueueFamilyIgnored;
            *(uint*)(barrier + BrovVulkLayout.MemberOffset["VkImageMemoryBarrier.dstQueueFamilyIndex"]) = QueueFamilyIgnored;
            *(IntPtr*)(barrier + BrovVulkLayout.MemberOffset["VkImageMemoryBarrier.image"]) = image;
            byte* range = barrier + BrovVulkLayout.MemberOffset["VkImageMemoryBarrier.subresourceRange"];
            *(int*)(range + BrovVulkLayout.MemberOffset["VkImageSubresourceRange.aspectMask"]) = BrovVulkConstants.VK_IMAGE_ASPECT_COLOR_BIT;
            *(uint*)(range + BrovVulkLayout.MemberOffset["VkImageSubresourceRange.levelCount"]) = 1;
            *(uint*)(range + BrovVulkLayout.MemberOffset["VkImageSubresourceRange.layerCount"]) = 1;
        }
    }
}
