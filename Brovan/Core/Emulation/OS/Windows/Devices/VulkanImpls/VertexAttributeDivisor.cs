using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace Brovan.Core.Emulation.OS.Windows
{
    // EXT on a KHR host, and divisor 0 as 0xFFFFFFFF: (instance - firstInstance) / 0xFFFFFFFF is 0 for every
    // uint32 instance, so each instance reads the firstInstance element as divisor 0 requires.
    internal static unsafe class VertexAttributeDivisor
    {
        internal const string ExtName = "VK_EXT_vertex_attribute_divisor";
        internal const string KhrName = "VK_KHR_vertex_attribute_divisor";
        internal const uint StPropertiesExt = (uint)BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VERTEX_ATTRIBUTE_DIVISOR_PROPERTIES_EXT;
        internal const uint StFeatures = (uint)BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VERTEX_ATTRIBUTE_DIVISOR_FEATURES;
        private const uint StPipelineState = (uint)BrovVulkConstants.VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_DIVISOR_STATE_CREATE_INFO;
        private const uint ZeroDivisorSubstitute = uint.MaxValue;

        internal static readonly IntPtr KhrNamePointer = Marshal.StringToHGlobalAnsi(KhrName);

        private static readonly int MaxDivisorExt = BrovVulkLayout.MemberOffset["VkPhysicalDeviceVertexAttributeDivisorPropertiesEXT.maxVertexAttribDivisor"];
        private static readonly int FeatureRate = BrovVulkLayout.MemberOffset["VkPhysicalDeviceVertexAttributeDivisorFeatures.vertexAttributeInstanceRateDivisor"];
        internal static readonly int FeatureZero = BrovVulkLayout.MemberOffset["VkPhysicalDeviceVertexAttributeDivisorFeatures.vertexAttributeInstanceRateZeroDivisor"];
        internal static readonly int Vulkan14Zero = BrovVulkLayout.MemberOffset["VkPhysicalDeviceVulkan14Features.vertexAttributeInstanceRateZeroDivisor"];
        private static readonly int PipelineVertexInput = BrovVulkLayout.MemberOffset["VkGraphicsPipelineCreateInfo.pVertexInputState"];
        private static readonly int StateCount = BrovVulkLayout.MemberOffset["VkPipelineVertexInputDivisorStateCreateInfo.vertexBindingDivisorCount"];
        private static readonly int StateDivisors = BrovVulkLayout.MemberOffset["VkPipelineVertexInputDivisorStateCreateInfo.pVertexBindingDivisors"];
        private static readonly int DescriptionSize = BrovVulkLayout.StructSize["VkVertexInputBindingDivisorDescription"];
        private static readonly int DescriptionDivisor = BrovVulkLayout.MemberOffset["VkVertexInputBindingDivisorDescription.divisor"];
        private static readonly int Binding2Size = BrovVulkLayout.StructSize["VkVertexInputBindingDescription2EXT"];
        private static readonly int Binding2Divisor = BrovVulkLayout.MemberOffset["VkVertexInputBindingDescription2EXT.divisor"];

        internal static bool StandsIn(Dictionary<string, uint> hostExtensions) =>
            !hostExtensions.ContainsKey(ExtName) && hostExtensions.ContainsKey(KhrName);

        internal static bool NeedsZeroDivisor(byte* hostFeatures, uint maxDivisor) =>
            *(uint*)(hostFeatures + FeatureRate) != 0 && *(uint*)(hostFeatures + FeatureZero) == 0 && maxDivisor == ZeroDivisorSubstitute;

        internal static void Properties(IntPtr node, uint maxDivisor) => *(uint*)(node + MaxDivisorExt) = maxDivisor;

        internal static void PatchPipeline(IntPtr info)
        {
            IntPtr vertexInput = *(IntPtr*)(info + PipelineVertexInput);
            if (vertexInput == IntPtr.Zero)
                return;

            byte* state = GenState.FindNode(vertexInput, (int)StPipelineState);
            if (state == null)
                return;

            uint count = *(uint*)(state + StateCount);
            IntPtr divisors = *(IntPtr*)(state + StateDivisors);
            for (uint i = 0; i < count && divisors != IntPtr.Zero; i++)
                Substitute(divisors + (int)(i * (uint)DescriptionSize) + DescriptionDivisor);
        }

        internal static void SetVertexInput(uint bindingCount, IntPtr bindings)
        {
            for (uint i = 0; i < bindingCount && bindings != IntPtr.Zero; i++)
                Substitute(bindings + (int)(i * (uint)Binding2Size) + Binding2Divisor);
        }


        internal sealed class Inputs
        {
            internal uint Instances, Divided;
            internal bool Dynamic, DynamicStride;
            internal readonly uint[] Strides = new uint[32];

            internal void Set(uint binding, uint stride, uint rate, uint divisor)
            {
                if (binding >= 32)
                    throw new InvalidOperationException("BrovVulk: vertex binding out of range.");
                if (rate == BrovVulkConstants.VK_VERTEX_INPUT_RATE_INSTANCE)
                {
                    Instances |= 1u << (int)binding;
                    if (divisor != 1)
                        Divided |= 1u << (int)binding;
                }
                Strides[binding] = stride;
            }
        }

        internal sealed class Bindings
        {
            internal readonly Inputs Current = new();
            internal readonly ulong[] Offsets = new ulong[32];
            internal readonly ulong[] Sizes = new ulong[32];

            internal void Bind(uint first, uint count, IntPtr offsets, IntPtr sizes, IntPtr strides)
            {
                for (uint i = 0; i < count; i++)
                {
                    Offsets[first + i] = ((ulong*)offsets)[i];
                    Sizes[first + i] = sizes == IntPtr.Zero ? ulong.MaxValue : ((ulong*)sizes)[i];
                    if (strides != IntPtr.Zero)
                        Current.Strides[first + i] = (uint)((ulong*)strides)[i];
                }
            }

            // A binding the base moves past its end reads the zero buffer, as a robust read past the end would. The
            // offset keeps its remainder by 16, so each attribute address keeps the alignment Vulkan requires.
            internal void Rebind(GenState st, IntPtr cmd, Inputs pipeline, IntPtr[]? buffers, uint first)
            {
                Inputs active = pipeline.Dynamic ? Current : pipeline;
                uint[] strides = pipeline.DynamicStride ? Current.Strides : active.Strides;
                bool passStrides = pipeline.DynamicStride && !pipeline.Dynamic;
                IntPtr* bound = stackalloc IntPtr[32];
                ulong* offsets = stackalloc ulong[32];
                ulong* sizes = stackalloc ulong[32];
                uint slots = 0;
                IntPtr zero = IntPtr.Zero;
                for (uint mask = active.Instances; mask != 0; mask &= mask - 1)
                {
                    int slot = System.Numerics.BitOperations.TrailingZeroCount(mask);
                    if (buffers == null || slot >= buffers.Length || buffers[slot] == IntPtr.Zero)
                        continue;
                    IntPtr buffer = buffers[slot];
                    ulong skip = (ulong)first * strides[slot];
                    ulong size = Sizes[slot], offset = Offsets[slot];
                    ulong total = st.BufferSize(buffer);
                    ulong room = offset < total ? total - offset : 0;
                    if (size != ulong.MaxValue)
                        room = Math.Min(room, size);
                    if (skip == 0 || skip < room)
                    {
                        offset += skip;
                        if (size != ulong.MaxValue)
                            size -= skip;
                    }
                    else
                    {
                        if (zero == IntPtr.Zero && (zero = Maintenance6.ZeroBuffer(st.StandIns, st, st.CallDevice)) == IntPtr.Zero)
                            throw new InvalidOperationException("BrovVulk: no zero buffer for a rebased vertex binding.");
                        buffer = zero;
                        offset = (offset + skip) % 16;
                        size = ulong.MaxValue;
                    }
                    bound[slot] = buffer;
                    offsets[slot] = offset;
                    sizes[slot] = size;
                    slots |= 1u << slot;
                }

                for (uint mask = slots; mask != 0; mask &= mask - 1)
                {
                    int slot = System.Numerics.BitOperations.TrailingZeroCount(mask);
                    ulong stride = strides[slot];
                    BrovVulkApi.vkCmdBindVertexBuffers2(cmd, (uint)slot, 1, (IntPtr)(bound + slot), (IntPtr)(offsets + slot),
                        sizes[slot] == ulong.MaxValue ? IntPtr.Zero : (IntPtr)(sizes + slot), passStrides ? (IntPtr)(&stride) : IntPtr.Zero);
                }
            }
        }

        private static readonly int DynamicState = BrovVulkLayout.MemberOffset["VkGraphicsPipelineCreateInfo.pDynamicState"];
        private static readonly int DynamicCount = BrovVulkLayout.MemberOffset["VkPipelineDynamicStateCreateInfo.dynamicStateCount"];
        private static readonly int Dynamics = BrovVulkLayout.MemberOffset["VkPipelineDynamicStateCreateInfo.pDynamicStates"];
        private static readonly int InputCount = BrovVulkLayout.MemberOffset["VkPipelineVertexInputStateCreateInfo.vertexBindingDescriptionCount"];
        private static readonly int InputBindings = BrovVulkLayout.MemberOffset["VkPipelineVertexInputStateCreateInfo.pVertexBindingDescriptions"];
        private static readonly int BindingSize = BrovVulkLayout.StructSize["VkVertexInputBindingDescription"];
        private static readonly int BindingNumber = BrovVulkLayout.MemberOffset["VkVertexInputBindingDescription.binding"];
        private static readonly int BindingRate = BrovVulkLayout.MemberOffset["VkVertexInputBindingDescription.inputRate"];
        private static readonly int BindingStride = BrovVulkLayout.MemberOffset["VkVertexInputBindingDescription.stride"];
        private static readonly int Binding2Number = BrovVulkLayout.MemberOffset["VkVertexInputBindingDescription2EXT.binding"];
        private static readonly int Binding2Rate = BrovVulkLayout.MemberOffset["VkVertexInputBindingDescription2EXT.inputRate"];
        private static readonly int Binding2Stride = BrovVulkLayout.MemberOffset["VkVertexInputBindingDescription2EXT.stride"];
        private static readonly int DescriptionBinding = BrovVulkLayout.MemberOffset["VkVertexInputBindingDivisorDescription.binding"];

        internal static Inputs? Read(IntPtr info)
        {
            IntPtr dynamicInfo = *(IntPtr*)(info + DynamicState);
            bool variableStride = false;
            if (dynamicInfo != IntPtr.Zero)
            {
                int* states = *(int**)(dynamicInfo + Dynamics);
                uint length = *(uint*)(dynamicInfo + DynamicCount);
                for (uint i = 0; states != null && i < length; i++)
                {
                    if (states[i] == BrovVulkConstants.VK_DYNAMIC_STATE_VERTEX_INPUT_EXT)
                        return new Inputs { Dynamic = true };
                    variableStride |= states[i] == BrovVulkConstants.VK_DYNAMIC_STATE_VERTEX_INPUT_BINDING_STRIDE;
                }
            }
            IntPtr vertex = *(IntPtr*)(info + PipelineVertexInput);
            byte* state = vertex == IntPtr.Zero ? null : GenState.FindNode(vertex, (int)StPipelineState);
            if (state == null)
                return null;
            uint count = *(uint*)(state + StateCount);
            IntPtr divisors = *(IntPtr*)(state + StateDivisors);
            uint mask = 0;
            for (uint i = 0; divisors != IntPtr.Zero && i < count; i++)
            {
                IntPtr row = divisors + (int)i * DescriptionSize;
                uint binding = *(uint*)(row + DescriptionBinding);
                if (binding >= 32)
                    throw new InvalidOperationException("BrovVulk: invalid divisor binding.");
                if (*(uint*)(row + DescriptionDivisor) != 1)
                    mask |= 1u << (int)binding;
            }
            if (mask == 0)
                return null;
            Inputs result = new() { DynamicStride = variableStride, Divided = mask };
            uint n = *(uint*)(vertex + InputCount);
            IntPtr list = *(IntPtr*)(vertex + InputBindings);
            for (uint i = 0; list != IntPtr.Zero && i < n; i++)
            {
                IntPtr row = list + (int)i * BindingSize;
                result.Set(*(uint*)(row + BindingNumber), *(uint*)(row + BindingStride), *(uint*)(row + BindingRate), 1);
            }
            return result;
        }

        internal static void ReadDynamic(Inputs inputs, uint count, IntPtr list)
        {
            inputs.Instances = inputs.Divided = 0;
            for (uint i = 0; list != IntPtr.Zero && i < count; i++)
            {
                IntPtr row = list + (int)i * Binding2Size;
                inputs.Set(*(uint*)(row + Binding2Number), *(uint*)(row + Binding2Stride),
                    *(uint*)(row + Binding2Rate), *(uint*)(row + Binding2Divisor));
            }
        }

        private static void Substitute(IntPtr divisor)
        {
            if (*(uint*)divisor == 0)
                *(uint*)divisor = ZeroDivisorSubstitute;
        }
    }
}
