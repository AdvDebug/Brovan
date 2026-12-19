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

        private static void Substitute(IntPtr divisor)
        {
            if (*(uint*)divisor == 0)
                *(uint*)divisor = ZeroDivisorSubstitute;
        }
    }
}
