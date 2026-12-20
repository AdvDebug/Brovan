using System;
using System.Collections.Generic;
using Brovan.Core.Settings;
using static Brovan.Core.Emulation.OS.Windows.BrovVulkConstants;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal static unsafe class ShaderData
    {
        internal static class L
        {
            internal static readonly int AllocateBytes = BrovVulkLayout.MemberOffset["VkMemoryAllocateInfo.allocationSize"];
            internal static readonly int AllocateInfoSize = BrovVulkLayout.StructSize["VkMemoryAllocateInfo"];
            internal static readonly int AllocateType = BrovVulkLayout.MemberOffset["VkMemoryAllocateInfo.memoryTypeIndex"];
            internal static readonly int BufferBytes = BrovVulkLayout.MemberOffset["VkBufferCreateInfo.size"];
            internal static readonly int BufferCreateSize = BrovVulkLayout.StructSize["VkBufferCreateInfo"];
            internal static readonly int BufferInfoBuffer = BrovVulkLayout.MemberOffset["VkDescriptorBufferInfo.buffer"];
            internal static readonly int BufferInfoOffset = BrovVulkLayout.MemberOffset["VkDescriptorBufferInfo.offset"];
            internal static readonly int BufferInfoRange = BrovVulkLayout.MemberOffset["VkDescriptorBufferInfo.range"];
            internal static readonly int BufferInfoSize = BrovVulkLayout.StructSize["VkDescriptorBufferInfo"];
            internal static readonly int BufferUsage = BrovVulkLayout.MemberOffset["VkBufferCreateInfo.usage"];
            internal static readonly int LayoutBindingBinding = BrovVulkLayout.MemberOffset["VkDescriptorSetLayoutBinding.binding"];
            internal static readonly int LayoutBindingCount = BrovVulkLayout.MemberOffset["VkDescriptorSetLayoutBinding.descriptorCount"];
            internal static readonly int LayoutBindingSize = BrovVulkLayout.StructSize["VkDescriptorSetLayoutBinding"];
            internal static readonly int LayoutBindingStages = BrovVulkLayout.MemberOffset["VkDescriptorSetLayoutBinding.stageFlags"];
            internal static readonly int LayoutBindingType = BrovVulkLayout.MemberOffset["VkDescriptorSetLayoutBinding.descriptorType"];
            internal static readonly int MemoryPropertiesSize = BrovVulkLayout.StructSize["VkPhysicalDeviceMemoryProperties"];
            internal static readonly int MemoryTypeCount = BrovVulkLayout.MemberOffset["VkPhysicalDeviceMemoryProperties.memoryTypeCount"];
            internal static readonly int MemoryTypeFlags = BrovVulkLayout.MemberOffset["VkMemoryType.propertyFlags"];
            internal static readonly int MemoryTypeSize = BrovVulkLayout.StructSize["VkMemoryType"];
            internal static readonly int MemoryTypes = BrovVulkLayout.MemberOffset["VkPhysicalDeviceMemoryProperties.memoryTypes"];
            internal static readonly int PipelineLayoutSetCount = BrovVulkLayout.MemberOffset["VkPipelineLayoutCreateInfo.setLayoutCount"];
            internal static readonly int PipelineLayoutSets = BrovVulkLayout.MemberOffset["VkPipelineLayoutCreateInfo.pSetLayouts"];
            internal static readonly int PipelineLayoutSize = BrovVulkLayout.StructSize["VkPipelineLayoutCreateInfo"];
            internal static readonly int PoolCreateSize = BrovVulkLayout.StructSize["VkDescriptorPoolCreateInfo"];
            internal static readonly int PoolMaxSets = BrovVulkLayout.MemberOffset["VkDescriptorPoolCreateInfo.maxSets"];
            internal static readonly int PoolSizeCount = BrovVulkLayout.MemberOffset["VkDescriptorPoolSize.descriptorCount"];
            internal static readonly int PoolSizeCountMember = BrovVulkLayout.MemberOffset["VkDescriptorPoolCreateInfo.poolSizeCount"];
            internal static readonly int PoolSizeSize = BrovVulkLayout.StructSize["VkDescriptorPoolSize"];
            internal static readonly int PoolSizeType = BrovVulkLayout.MemberOffset["VkDescriptorPoolSize.type"];
            internal static readonly int PoolSizes = BrovVulkLayout.MemberOffset["VkDescriptorPoolCreateInfo.pPoolSizes"];
            internal static readonly int RequirementsBytes = BrovVulkLayout.MemberOffset["VkMemoryRequirements.size"];
            internal static readonly int RequirementsSize = BrovVulkLayout.StructSize["VkMemoryRequirements"];
            internal static readonly int RequirementsTypes = BrovVulkLayout.MemberOffset["VkMemoryRequirements.memoryTypeBits"];
            internal static readonly int SetAllocateCount = BrovVulkLayout.MemberOffset["VkDescriptorSetAllocateInfo.descriptorSetCount"];
            internal static readonly int SetAllocateLayouts = BrovVulkLayout.MemberOffset["VkDescriptorSetAllocateInfo.pSetLayouts"];
            internal static readonly int SetAllocatePool = BrovVulkLayout.MemberOffset["VkDescriptorSetAllocateInfo.descriptorPool"];
            internal static readonly int SetAllocateSize = BrovVulkLayout.StructSize["VkDescriptorSetAllocateInfo"];
            internal static readonly int SetLayoutBindingCount = BrovVulkLayout.MemberOffset["VkDescriptorSetLayoutCreateInfo.bindingCount"];
            internal static readonly int SetLayoutBindings = BrovVulkLayout.MemberOffset["VkDescriptorSetLayoutCreateInfo.pBindings"];
            internal static readonly int SetLayoutSize = BrovVulkLayout.StructSize["VkDescriptorSetLayoutCreateInfo"];
            internal static readonly int WriteBinding = BrovVulkLayout.MemberOffset["VkWriteDescriptorSet.dstBinding"];
            internal static readonly int WriteBufferInfo = BrovVulkLayout.MemberOffset["VkWriteDescriptorSet.pBufferInfo"];
            internal static readonly int WriteCount = BrovVulkLayout.MemberOffset["VkWriteDescriptorSet.descriptorCount"];
            internal static readonly int WriteImageInfo = BrovVulkLayout.MemberOffset["VkWriteDescriptorSet.pImageInfo"];
            internal static readonly int WriteSet = BrovVulkLayout.MemberOffset["VkWriteDescriptorSet.dstSet"];
            internal static readonly int WriteSize = BrovVulkLayout.StructSize["VkWriteDescriptorSet"];
            internal static readonly int WriteType = BrovVulkLayout.MemberOffset["VkWriteDescriptorSet.descriptorType"];
        }

        internal static void FillWrite(IntPtr write, IntPtr set, uint binding, int type, IntPtr imageInfo, IntPtr bufferInfo)
        {
            *(uint*)write = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
            *(IntPtr*)(write + L.WriteSet) = set;
            *(uint*)(write + L.WriteBinding) = binding;
            *(uint*)(write + L.WriteCount) = 1;
            *(int*)(write + L.WriteType) = type;
            *(IntPtr*)(write + L.WriteImageInfo) = imageInfo;
            *(IntPtr*)(write + L.WriteBufferInfo) = bufferInfo;
        }

        internal static int HostVisibleType(IntPtr physicalDevice, uint allowed)
        {
            if (physicalDevice == IntPtr.Zero)
                return -1;

            byte* properties = stackalloc byte[L.MemoryPropertiesSize];
            new Span<byte>(properties, L.MemoryPropertiesSize).Clear();
            BrovVulkApi.vkGetPhysicalDeviceMemoryProperties(physicalDevice, (IntPtr)properties);
            uint count = *(uint*)(properties + L.MemoryTypeCount);
            for (uint i = 0; i < count && i < 32; i++)
            {
                uint flags = *(uint*)(properties + L.MemoryTypes + (int)(i * (uint)L.MemoryTypeSize) + L.MemoryTypeFlags);
                if ((allowed & (1u << (int)i)) != 0 && (flags & (VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT)) == (VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT))
                    return (int)i;
            }

            return -1;
        }

        private static readonly int[] Limits =
        {
            BrovVulkLayout.MemberOffset["VkPhysicalDeviceLimits.maxPerStageDescriptorStorageBuffers"],
            BrovVulkLayout.MemberOffset["VkPhysicalDeviceLimits.maxDescriptorSetStorageBuffers"],
            BrovVulkLayout.MemberOffset["VkPhysicalDeviceLimits.maxPerStageResources"],
        };

        private static readonly int[] Indexing = IndexingOffsets("VkPhysicalDeviceDescriptorIndexingProperties");
        private static readonly int[] Core12 = IndexingOffsets("VkPhysicalDeviceVulkan12Properties");

        private static int[] IndexingOffsets(string type) =>
        [
            BrovVulkLayout.MemberOffset[type + ".maxPerStageDescriptorUpdateAfterBindStorageBuffers"],
            BrovVulkLayout.MemberOffset[type + ".maxDescriptorSetUpdateAfterBindStorageBuffers"],
            BrovVulkLayout.MemberOffset[type + ".maxPerStageUpdateAfterBindResources"],
        ];

        private const uint GuestUpdateAfterBindFloor = 500000;
        private const uint GuestStorageBufferFloor = 128;

        internal static bool HasCapacity(IntPtr limits, uint count, bool indexing)
        {
            foreach (int offset in indexing ? Indexing : Limits)
            {
                uint available = *(uint*)(limits + offset);
                if (available < count || available - count < (indexing ? GuestUpdateAfterBindFloor : GuestStorageBufferFloor))
                    return false;
            }
            return true;
        }

        internal static void Reserve(IntPtr properties, uint count, int type)
        {
            int[] offsets = type == 0 ? Limits : type == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_PROPERTIES ? Core12 : Indexing;
            foreach (int offset in offsets)
            {
                uint* value = (uint*)(properties + offset);
                *value -= Math.Min(count, *value);
            }
        }

        private const int PoolSets = 128;

        internal sealed class Pools
        {
            public readonly List<IntPtr> Handles = new List<IntPtr>();
            public readonly bool Charged;
            public int PoolIndex;
            public int PoolUsed;
            public long Charge;

            internal Pools(bool charged) => Charged = charged;

            internal void Reset(IntPtr device)
            {
                foreach (IntPtr pool in Handles)
                    BrovVulkApi.vkResetDescriptorPool(device, pool, 0);
                PoolIndex = 0;
                PoolUsed = 0;
            }

            internal void Release(GenState st, IntPtr device)
            {
                st.StandIns.PoolDescriptors -= Charge;
                Charge = 0;
                foreach (IntPtr pool in Handles)
                    BrovVulkApi.vkDestroyDescriptorPool(device, pool, IntPtr.Zero);
                Handles.Clear();
                PoolIndex = PoolUsed = 0;
            }
        }

        internal static IntPtr AllocateSets(GenState st, IntPtr device, IntPtr layout, Pools pools, uint count, uint buffers, uint images)
        {
            IntPtr sets = st.Alloc(BrovVulkGenStruct.CheckedBytes(count, 8));
            IntPtr layouts = st.Alloc(BrovVulkGenStruct.CheckedBytes(Math.Min(count, PoolSets), 8));
            for (uint k = 0; k < Math.Min(count, PoolSets); k++)
                *(IntPtr*)(layouts + (int)(k * 8)) = layout;

            IntPtr info = st.Alloc(L.SetAllocateSize);
            *(uint*)info = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
            *(IntPtr*)(info + L.SetAllocateLayouts) = layouts;

            uint done = 0;
            while (done < count)
            {
                if (pools.PoolIndex >= pools.Handles.Count)
                {
                    long charge = PoolSets * (buffers + images);
                    if (pools.Charged && charge > MemoryBudget.VulkanHeldDescriptors - st.StandIns.PoolDescriptors)
                        return IntPtr.Zero;
                    IntPtr pool = CreatePool(st, device, buffers, images);
                    if (pool == IntPtr.Zero)
                        return IntPtr.Zero;
                    pools.Handles.Add(pool);
                    if (pools.Charged)
                    {
                        pools.Charge += charge;
                        st.StandIns.PoolDescriptors += charge;
                    }
                    pools.PoolUsed = 0;
                }

                uint take = Math.Min(count - done, (uint)(PoolSets - pools.PoolUsed));
                if (take == 0)
                {
                    pools.PoolIndex++;
                    pools.PoolUsed = 0;
                    continue;
                }

                *(IntPtr*)(info + L.SetAllocatePool) = pools.Handles[pools.PoolIndex];
                *(uint*)(info + L.SetAllocateCount) = take;
                if (BrovVulkApi.vkAllocateDescriptorSets(device, info, sets + (int)(done * 8)) < 0)
                    return IntPtr.Zero;

                pools.PoolUsed += (int)take;
                done += take;
            }

            return sets;
        }

        private static IntPtr CreatePool(GenState st, IntPtr device, uint buffers, uint images)
        {
            IntPtr sizes = st.Alloc(2 * L.PoolSizeSize);
            *(int*)(sizes + L.PoolSizeType) = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            *(uint*)(sizes + L.PoolSizeCount) = PoolSets * buffers;
            *(int*)(sizes + L.PoolSizeSize + L.PoolSizeType) = VK_DESCRIPTOR_TYPE_STORAGE_IMAGE;
            *(uint*)(sizes + L.PoolSizeSize + L.PoolSizeCount) = PoolSets * images;
            IntPtr info = st.Alloc(L.PoolCreateSize);
            *(uint*)info = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
            *(uint*)(info + L.PoolMaxSets) = PoolSets;
            *(uint*)(info + L.PoolSizeCountMember) = images == 0 ? 1u : 2u;
            *(IntPtr*)(info + L.PoolSizes) = sizes;
            IntPtr pool = IntPtr.Zero;
            if (BrovVulkApi.vkCreateDescriptorPool(device, info, IntPtr.Zero, (IntPtr)(&pool)) < 0)
                return IntPtr.Zero;
            return pool;
        }

        internal sealed class Storage
        {
            internal IntPtr Buffer, Memory, Mapped;
            internal uint Count;
            internal long Bytes;

            internal void Release(GenState st, IntPtr device)
            {
                if (Mapped != IntPtr.Zero)
                    BrovVulkApi.vkUnmapMemory(device, Memory);
                if (Buffer != IntPtr.Zero)
                    BrovVulkApi.vkDestroyBuffer(device, Buffer, IntPtr.Zero);
                if (Memory != IntPtr.Zero)
                    BrovVulkApi.vkFreeMemory(device, Memory, IntPtr.Zero);
                st.StandIns.ShaderTableBytes -= Bytes;
                Mapped = Buffer = Memory = IntPtr.Zero;
                Bytes = Count = 0;
            }

            internal uint this[uint index]
            {
                get => index < Count ? ((uint*)Mapped)[index] : throw new InvalidOperationException("BrovVulk: invalid shader data index.");
                set
                {
                    if (index >= Count)
                        throw new InvalidOperationException("BrovVulk: invalid shader data index.");
                    ((uint*)Mapped)[index] = value;
                }
            }
        }

        internal static Storage Allocate(GenState st, IntPtr device, ulong words)
        {
            if (words == 0 || words > (ulong)MemoryBudget.VulkanShaderTableBytes / 4 || words * 4 > st.DeviceGapsOf(device)!.StorageRange)
                throw new InvalidOperationException("BrovVulk: shader data exceeds storage range.");

            IntPtr info = st.Alloc(L.BufferCreateSize);
            *(uint*)info = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
            *(ulong*)(info + L.BufferBytes) = words * 4;
            *(uint*)(info + L.BufferUsage) = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT;
            IntPtr buffer = IntPtr.Zero, memory = IntPtr.Zero, mapped = IntPtr.Zero;
            Storage storage = new();
            if (BrovVulkApi.vkCreateBuffer(device, info, IntPtr.Zero, (IntPtr)(&buffer)) < 0 || buffer == IntPtr.Zero)
                throw new InvalidOperationException("BrovVulk: shader buffer creation failed.");
            storage.Buffer = buffer;
            try
            {
                IntPtr requirements = st.Alloc(L.RequirementsSize);
                BrovVulkApi.vkGetBufferMemoryRequirements(device, buffer, requirements);
                ulong bytes = *(ulong*)(requirements + L.RequirementsBytes);
                st.TryGetDevicePhysical(device, out IntPtr physical);
                int type = HostVisibleType(physical, *(uint*)(requirements + L.RequirementsTypes));
                if (type < 0 || bytes < words * 4 || bytes > (ulong)(MemoryBudget.VulkanShaderTableBytes - st.StandIns.ShaderTableBytes))
                    throw new InvalidOperationException("BrovVulk: shader data does not fit in coherent memory.");

                IntPtr allocate = st.Alloc(L.AllocateInfoSize);
                *(uint*)allocate = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
                *(ulong*)(allocate + L.AllocateBytes) = bytes;
                *(uint*)(allocate + L.AllocateType) = (uint)type;
                if (BrovVulkApi.vkAllocateMemory(device, allocate, IntPtr.Zero, (IntPtr)(&memory)) < 0 || memory == IntPtr.Zero)
                    throw new InvalidOperationException("BrovVulk: shader memory allocation failed.");
                storage.Memory = memory;
                if (BrovVulkApi.vkBindBufferMemory(device, buffer, memory, 0) < 0 ||
                    BrovVulkApi.vkMapMemory(device, memory, 0, bytes, 0, (IntPtr)(&mapped)) < 0 || mapped == IntPtr.Zero)
                    throw new InvalidOperationException("BrovVulk: shader memory mapping failed.");
                storage.Mapped = mapped;
                storage.Count = (uint)words;
                storage.Bytes = (long)bytes;
                st.StandIns.ShaderTableBytes += (long)bytes;
                new Span<uint>((void*)mapped, (int)words).Clear();
                return storage;
            }
            catch
            {
                storage.Release(st, device);
                throw;
            }
        }

        internal sealed class Device
        {
            internal IntPtr Empty, Layout;
            internal uint Slot;
        }

        private static IntPtr MakeLayout(GenState st, IntPtr device, uint count)
        {
            IntPtr bindings = count == 0 ? IntPtr.Zero : st.Alloc((int)count * L.LayoutBindingSize);
            for (int i = 0; i < count; i++)
            {
                IntPtr b = bindings + i * L.LayoutBindingSize;
                *(uint*)(b + L.LayoutBindingBinding) = (uint)i;
                *(uint*)(b + L.LayoutBindingType) = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
                *(uint*)(b + L.LayoutBindingCount) = 1;
                *(uint*)(b + L.LayoutBindingStages) = VK_SHADER_STAGE_ALL;
            }
            IntPtr info = st.Alloc(L.SetLayoutSize);
            *(uint*)info = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
            *(uint*)(info + L.SetLayoutBindingCount) = count;
            *(IntPtr*)(info + L.SetLayoutBindings) = bindings;
            IntPtr layout = IntPtr.Zero;
            if (BrovVulkApi.vkCreateDescriptorSetLayout(device, info, IntPtr.Zero, (IntPtr)(&layout)) < 0 || layout == IntPtr.Zero)
                throw new InvalidOperationException("BrovVulk: private descriptor layout failed.");
            return layout;
        }

        internal static Device For(GenState st, IntPtr device)
        {
            if (st.StandIns.Data.TryGetValue(device, out Device? data))
                return data;

            data = new Device { Slot = st.DeviceGapsOf(device)!.MaxBoundDescriptorSets };
            data.Empty = MakeLayout(st, device, 0);
            try
            {
                data.Layout = MakeLayout(st, device, data.Slot + 1);
                st.StandIns.Data.Add(device, data);
                return data;
            }
            catch
            {
                BrovVulkApi.vkDestroyDescriptorSetLayout(device, data.Empty, IntPtr.Zero);
                throw;
            }
        }

        internal static void Release(GenState st, IntPtr device)
        {
            if (!st.StandIns.Data.Remove(device, out Device? data))
                return;
            BrovVulkApi.vkDestroyDescriptorSetLayout(device, data.Layout, IntPtr.Zero);
            BrovVulkApi.vkDestroyDescriptorSetLayout(device, data.Empty, IntPtr.Zero);
        }

        internal sealed class Commands
        {
            private readonly Pools _sets = new(true);
            private readonly List<Storage> _blocks = new();
            private uint _next;

            internal void Reset(IntPtr device)
            {
                _sets.Reset(device);
                _next = 0;
            }

            internal void Release(GenState st, IntPtr device)
            {
                _sets.Release(st, device);
                foreach (Storage block in _blocks)
                    block.Release(st, device);
                _blocks.Clear();
            }

            internal void Bind(GenState st, IntPtr cmd, int point, IntPtr layout, uint mask, uint instance, int pushSlot, uint[]? pushed)
            {
                IntPtr device = st.CallDevice;
                Device data = For(st, device);
                uint count = data.Slot + 1;
                IntPtr sets = AllocateSets(st, device, data.Layout, _sets, 1, count, 0);
                if (sets == IntPtr.Zero)
                    throw new InvalidOperationException("BrovVulk: no private descriptor set available.");

                VulkanStandIns.DeviceGaps gaps = st.DeviceGapsOf(device)!;
                uint alignment = Math.Max(4u, gaps.StorageAlignment);
                uint step = alignment + ((gaps.MaxPushDescriptors * 4 + alignment - 1) & ~(alignment - 1));
                int block = (int)(_next / PoolSets);
                uint offset = _next % PoolSets * step;
                if (block == _blocks.Count)
                    _blocks.Add(Allocate(st, device, PoolSets * step / 4));
                Storage values = _blocks[block];
                values[offset / 4] = instance;
                if (pushed != null)
                    pushed.CopyTo(new Span<uint>((void*)values.Mapped, (int)values.Count).Slice((int)((offset + alignment) / 4), pushed.Length));
                _next++;

                IntPtr writes = st.Alloc((int)count * L.WriteSize);
                IntPtr infos = st.Alloc((int)count * L.BufferInfoSize);
                for (int i = 0; i < count; i++)
                {
                    bool push = i == pushSlot && pushed!.Length != 0;
                    Storage table = push || i == data.Slot || (mask & (1u << i)) == 0 ? values : st.BoundPrefixes(point, i);
                    IntPtr info = infos + i * L.BufferInfoSize;
                    *(IntPtr*)(info + L.BufferInfoBuffer) = table.Buffer;
                    *(ulong*)(info + L.BufferInfoOffset) = push ? offset + alignment : table == values ? offset : 0;
                    *(ulong*)(info + L.BufferInfoRange) = push ? (uint)pushed!.Length * 4 : table == values ? 4 : table.Count * 4;
                    FillWrite(writes + i * L.WriteSize, *(IntPtr*)sets, (uint)i,
                        VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, IntPtr.Zero, info);
                }
                BrovVulkApi.vkUpdateDescriptorSets(device, count, writes, 0, IntPtr.Zero);
                BrovVulkApi.vkCmdBindDescriptorSets(cmd, point, layout, data.Slot, 1, sets, 0, IntPtr.Zero);
            }
        }

        internal static IntPtr Pad(GenState st, IntPtr device, IntPtr info)
        {
            if ((st.DeviceStandIns(device) & VulkanStandIns.ShaderDataBits) == 0)
                return info;
            Device data = For(st, device);
            uint count = *(uint*)(info + L.PipelineLayoutSetCount);
            IntPtr* source = *(IntPtr**)(info + L.PipelineLayoutSets);
            if (count > data.Slot || (source == null && count != 0))
                throw new InvalidOperationException("BrovVulk: private set slot unavailable.");
            IntPtr* layouts = (IntPtr*)st.Alloc((int)(data.Slot + 1) * sizeof(IntPtr));
            for (uint i = 0; i < data.Slot; i++)
                layouts[i] = i < count ? source[i] : data.Empty;
            layouts[data.Slot] = data.Layout;
            IntPtr copy = st.Alloc(L.PipelineLayoutSize);
            new ReadOnlySpan<byte>((void*)info, L.PipelineLayoutSize).CopyTo(new Span<byte>((void*)copy, L.PipelineLayoutSize));
            *(uint*)(copy + L.PipelineLayoutSetCount) = data.Slot + 1;
            *(IntPtr*)(copy + L.PipelineLayoutSets) = (IntPtr)layouts;
            return copy;
        }
    }
}
