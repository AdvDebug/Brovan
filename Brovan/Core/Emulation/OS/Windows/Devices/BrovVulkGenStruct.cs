using System;
using System.Numerics;
using System.Runtime.InteropServices;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal static unsafe class BrovVulkGenStruct
    {
        private const uint MaxElems = 1u << 20;
        private const long MaxBytes = 256L << 20;

        // Past this size a count-array output is sized by the driver's own count, because the driver never
        // writes more elements than it has.
        internal const int UnqueriedOutputBytes = 64 << 10;

        private static readonly int[] WireMinimum = WireMinimums();

        private static readonly int SamplerCreateInfoSid = Array.IndexOf(BrovVulkStructMeta.STypes, (uint)BrovVulkConstants.VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO);
        private static readonly int SamplerAddressModeU = BrovVulkLayout.MemberOffset["VkSamplerCreateInfo.addressModeU"];
        private static readonly int SamplerAddressModeV = BrovVulkLayout.MemberOffset["VkSamplerCreateInfo.addressModeV"];
        private static readonly int SamplerAddressModeW = BrovVulkLayout.MemberOffset["VkSamplerCreateInfo.addressModeW"];
        private static readonly int SamplerBorderColor = BrovVulkLayout.MemberOffset["VkSamplerCreateInfo.borderColor"];
        private static readonly int BarrierSid = Array.IndexOf(BrovVulkStructMeta.STypes, (uint)BrovVulkConstants.VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER);
        private static readonly int Barrier2Sid = Array.IndexOf(BrovVulkStructMeta.STypes, (uint)BrovVulkConstants.VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2);
        private static readonly int ImageCreateInfoSid = Array.IndexOf(BrovVulkStructMeta.STypes, (uint)BrovVulkConstants.VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO);
        private static readonly int BufferViewCreateInfoSid = Array.IndexOf(BrovVulkStructMeta.STypes, (uint)BrovVulkConstants.VK_STRUCTURE_TYPE_BUFFER_VIEW_CREATE_INFO);
        private static readonly int BufferViewBuffer = BrovVulkLayout.MemberOffset["VkBufferViewCreateInfo.buffer"];
        internal static readonly int BufferViewOffset = BrovVulkLayout.MemberOffset["VkBufferViewCreateInfo.offset"];
        internal static readonly int BufferViewRange = BrovVulkLayout.MemberOffset["VkBufferViewCreateInfo.range"];
        private static readonly int ImageViewCreateInfoSid = Array.IndexOf(BrovVulkStructMeta.STypes, (uint)BrovVulkConstants.VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO);
        private static readonly int PipelineLayoutSid = Array.IndexOf(BrovVulkStructMeta.STypes, (uint)BrovVulkConstants.VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO);
        private static readonly int[] ColorCounts = ColorCountMembers(
            (BrovVulkConstants.VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO, "VkPipelineRenderingCreateInfo.colorAttachmentCount"),
            (BrovVulkConstants.VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO, "VkPipelineColorBlendStateCreateInfo.attachmentCount"),
            (BrovVulkConstants.VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_LOCATION_INFO, "VkRenderingAttachmentLocationInfo.colorAttachmentCount"),
            (BrovVulkConstants.VK_STRUCTURE_TYPE_RENDERING_INPUT_ATTACHMENT_INDEX_INFO, "VkRenderingInputAttachmentIndexInfo.colorAttachmentCount"),
            (BrovVulkConstants.VK_STRUCTURE_TYPE_PIPELINE_COLOR_WRITE_CREATE_INFO_EXT, "VkPipelineColorWriteCreateInfoEXT.attachmentCount"),
            (BrovVulkConstants.VK_STRUCTURE_TYPE_ATTACHMENT_SAMPLE_COUNT_INFO_AMD, "VkAttachmentSampleCountInfoAMD.colorAttachmentCount"));
        private static readonly int GraphicsPipelineSid = Array.IndexOf(BrovVulkStructMeta.STypes, (uint)BrovVulkConstants.VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO);
        private static readonly int GraphicsPipelinePass = BrovVulkLayout.MemberOffset["VkGraphicsPipelineCreateInfo.renderPass"];
        private static readonly int GraphicsPipelineSubpass = BrovVulkLayout.MemberOffset["VkGraphicsPipelineCreateInfo.subpass"];
        private static readonly int PipelineRobustnessSid = Array.IndexOf(BrovVulkStructMeta.STypes, (uint)BrovVulkConstants.VK_STRUCTURE_TYPE_PIPELINE_ROBUSTNESS_CREATE_INFO);
        private static readonly int PipelineRobustnessBehaviours = BrovVulkLayout.MemberOffset["VkPipelineRobustnessCreateInfo.storageBuffers"];
        private static readonly int PipelineRobustnessBehavioursEnd = BrovVulkLayout.MemberOffset["VkPipelineRobustnessCreateInfo.images"] + 4;
        private static readonly int SpecializationEntryCount = BrovVulkLayout.MemberOffset["VkSpecializationInfo.mapEntryCount"];
        private static readonly int SpecializationEntries = BrovVulkLayout.MemberOffset["VkSpecializationInfo.pMapEntries"];
        private static readonly int SpecializationDataSize = BrovVulkLayout.MemberOffset["VkSpecializationInfo.dataSize"];
        private static readonly int SpecializationMapEntrySize = BrovVulkLayout.StructSize["VkSpecializationMapEntry"];
        private static readonly int SpecializationEntryOffset = BrovVulkLayout.MemberOffset["VkSpecializationMapEntry.offset"];
        private static readonly int SpecializationEntryBytes = BrovVulkLayout.MemberOffset["VkSpecializationMapEntry.size"];

        // The slot is sized from the descriptor id, so a node whose sType names a different struct would let
        // a reader of the chain write outside the slot.
        internal static uint CheckedSType(uint sType, int sid)
        {
            uint want = BrovVulkStructMeta.STypes[sid];
            if (want != 0 && sType != want)
                throw new InvalidOperationException($"BrovVulk generic: sType {sType} does not match the chain node type.");

            return sType;
        }

        internal static int CheckedBytes(uint n, int elem)
        {
            if (elem <= 0)
                throw new InvalidOperationException("BrovVulk generic: non-positive element size.");
            if (n == 0)
                return 0;
            if (n > MaxElems)
                throw new InvalidOperationException($"BrovVulk generic: array count {n} exceeds cap.");
            long total = (long)n * elem;
            if (total > MaxBytes)
                throw new InvalidOperationException($"BrovVulk generic: allocation {total} bytes exceeds cap.");
            return (int)total;
        }

        internal static int CheckedWireBytes(uint n, int elem, GenReader r, int wireElem)
        {
            if (wireElem > 0 && n > (uint)r.Remaining / (uint)wireElem)
                throw new InvalidOperationException($"BrovVulk generic: array count {n} exceeds the payload.");
            return CheckedBytes(n, elem);
        }

        internal static int CheckedStructArrayBytes(uint n, int sid, GenReader r)
            => CheckedWireBytes(n, BrovVulkStructMeta.Sizes[sid], r, WireMinimum[sid]);

        private static int[] WireMinimums()
        {
            int[] minimum = new int[BrovVulkStructMeta.Sizes.Length];
            Array.Fill(minimum, -1);
            for (int sid = 0; sid < minimum.Length; sid++)
                WireMinimumOf(sid, minimum);
            return minimum;
        }

        // Mirrors what RebuildAt reads for each member kind.
        private static int WireMinimumOf(int sid, int[] minimum)
        {
            if (minimum[sid] >= 0)
                return minimum[sid];

            int bytes = 0;
            foreach (BvkM d in BrovVulkStructMeta.Members[sid])
            {
                bytes += d.Kind switch
                {
                    BvkMK.Scalar => d.Size,
                    BvkMK.StructValue => WireMinimumOf(d.Sub, minimum),
                    BvkMK.Ignore or BvkMK.SelectArray => 0,
                    _ => 4,
                };
            }

            return minimum[sid] = bytes;
        }

        private static void VerifyArrayLen(IntPtr dst, in BvkM d, uint n)
        {
            uint Declared = *(uint*)(dst + d.LenOffset);
            if (d.LenSamples)
                Declared = (Declared + 31) / 32;
            if (n != 0 && n != Declared)
                throw new InvalidOperationException("BrovVulk generic: array length mismatch.");

            if (n == 0 && Declared != 0 && !d.Optional)
                throw new InvalidOperationException("BrovVulk generic: required array is null but its count is non-zero.");
        }

        // The loader ends the process on a NULL pointer the spec marks required.
        public static IntPtr RebuildRequired(int sid, GenReader r, GenState st, string type)
        {
            if (r.ReadU32() == 0)
                throw new InvalidOperationException($"BrovVulk generic: null pointer where {type} is required.");
            return Rebuild(sid, r, st);
        }

        public static IntPtr Rebuild(int sid, GenReader r, GenState st)
        {
            IntPtr p = st.Alloc(BrovVulkStructMeta.Sizes[sid]);
            RebuildAt(sid, r, st, p);
            return p;
        }

        public static void RebuildAt(int sid, GenReader r, GenState st, IntPtr dst)
        {
            // BvkM is wide enough that a by-value foreach copies it on every member of every array element.
            BvkM[] Members = BrovVulkStructMeta.Members[sid];
            for (int mi = 0; mi < Members.Length; mi++)
            {
                ref readonly BvkM d = ref Members[mi];
                IntPtr fp = dst + d.Offset;
                switch (d.Kind)
                {
                    case BvkMK.Scalar:
                        r.CopyScalar(fp, d.Size);
                        break;
                    case BvkMK.Handle:
                        *(IntPtr*)fp = d.Optional
                            ? st.Lookup(r.ReadU32(), d.HandleType)
                            : st.LookupRequired(r.ReadU32(), d.HandleType);
                        break;
                    case BvkMK.StructValue:
                        RebuildAt(d.Sub, r, st, fp);
                        break;
                    case BvkMK.StructPtr:
                    {
                        uint has = r.ReadU32();
                        if (has == 0 && !d.Optional)
                            throw new InvalidOperationException($"BrovVulk generic: null pointer where struct {d.Sub} is required.");
                        *(IntPtr*)fp = has != 0 ? Rebuild(d.Sub, r, st) : IntPtr.Zero;
                        break;
                    }
                    case BvkMK.StructArray:
                    {
                        uint n = r.ReadU32();
                        VerifyArrayLen(dst, d, n);
                        if (n > 0)
                        {
                            int esz = BrovVulkStructMeta.Sizes[d.Sub];
                            int bytes = CheckedStructArrayBytes(n, d.Sub, r);
                            IntPtr arr = st.Alloc(bytes);
                            for (uint k = 0; k < n; k++)
                                RebuildAt(d.Sub, r, st, arr + (int)(k * (uint)esz));
                            *(IntPtr*)fp = arr;
                        }
                        else *(IntPtr*)fp = IntPtr.Zero;
                        break;
                    }
                    case BvkMK.HandleArray:
                    {
                        uint n = r.ReadU32();
                        VerifyArrayLen(dst, d, n);
                        if (n > 0)
                        {
                            IntPtr arr = st.Alloc(CheckedWireBytes(n, 8, r, 4));
                            for (uint k = 0; k < n; k++)
                            {
                                IntPtr h = st.Lookup(r.ReadU32(), d.HandleType);

                                if (h == IntPtr.Zero && !d.OptionalElements)
                                    throw new InvalidOperationException($"BrovVulk generic: null {d.HandleType} in a required array.");

                                *(IntPtr*)(arr + (int)(k * 8)) = h;
                            }
                            *(IntPtr*)fp = arr;
                        }
                        else *(IntPtr*)fp = IntPtr.Zero;
                        break;
                    }
                    case BvkMK.ScalarArray:
                    {
                        uint n = r.ReadU32();
                        VerifyArrayLen(dst, d, n);
                        if (n > 0)
                        {
                            int bytes = CheckedWireBytes(n, d.Size, r, d.Size);
                            IntPtr arr = st.Alloc(bytes);
                            r.CopyInto(arr, (uint)bytes);
                            *(IntPtr*)fp = arr;
                        }
                        else *(IntPtr*)fp = IntPtr.Zero;
                        break;
                    }
                    case BvkMK.StringZ:
                    {
                        uint l = r.ReadU32();
                        if (l > 0)
                        {
                            IntPtr s = st.Alloc(CheckedWireBytes(l, 1, r, 1) + 1);
                            r.CopyInto(s, l);
                            *(IntPtr*)fp = s;
                        }
                        else *(IntPtr*)fp = IntPtr.Zero;
                        break;
                    }
                    case BvkMK.StringArray:
                    {
                        uint n = r.ReadU32();
                        VerifyArrayLen(dst, d, n);
                        if (n > 0)
                        {
                            IntPtr arr = st.Alloc(CheckedWireBytes(n, 8, r, 4));
                            for (uint k = 0; k < n; k++)
                            {
                                uint l = r.ReadU32();
                                IntPtr s = st.Alloc(CheckedWireBytes(l, 1, r, 1) + 1);
                                if (l > 0) r.CopyInto(s, l);
                                *(IntPtr*)(arr + (int)(k * 8)) = s;
                            }
                            *(IntPtr*)fp = arr;
                        }
                        else *(IntPtr*)fp = IntPtr.Zero;
                        break;
                    }
                    case BvkMK.BlobPtr:
                    {
                        uint n = r.ReadU32();
                        ulong declared = d.Size == 8 ? *(ulong*)(dst + d.LenOffset) : *(uint*)(dst + d.LenOffset);
                        if (n != declared)
                            throw new InvalidOperationException("BrovVulk generic: blob length mismatch.");
                        if (n > 0)
                        {
                            IntPtr s = st.Alloc(CheckedWireBytes(n, 1, r, 1));
                            r.CopyInto(s, n);
                            *(IntPtr*)fp = s;
                        }
                        else *(IntPtr*)fp = IntPtr.Zero;
                        break;
                    }
                    case BvkMK.SelectArray:
                    {
                        uint dt = *(uint*)(dst + d.SelOffset);
                        if (dt < 32 && (d.SelMask & (1u << (int)dt)) != 0)
                        {
                            uint n = r.ReadU32();
                            if (n != *(uint*)(dst + d.LenOffset))
                                throw new InvalidOperationException("BrovVulk generic: descriptor array length mismatch.");
                            if (n > 0 && d.Sub >= 0)
                            {
                                int esz = BrovVulkStructMeta.Sizes[d.Sub];
                                IntPtr arr = st.Alloc(CheckedStructArrayBytes(n, d.Sub, r));
                                for (uint k = 0; k < n; k++)
                                    RebuildAt(d.Sub, r, st, arr + (int)(k * (uint)esz));
                                *(IntPtr*)fp = arr;
                            }
                            else if (n > 0)
                            {
                                IntPtr arr = st.Alloc(CheckedWireBytes(n, 8, r, 4));
                                for (uint k = 0; k < n; k++)
                                    *(IntPtr*)(arr + (int)(k * 8)) = st.Lookup(r.ReadU32(), d.HandleType);
                                *(IntPtr*)fp = arr;
                            }
                            else *(IntPtr*)fp = IntPtr.Zero;
                        }
                        else *(IntPtr*)fp = IntPtr.Zero;
                        break;
                    }
                    case BvkMK.PNext:
                    {
                        uint has = r.ReadU32();
                        if (has != 0)
                        {
                            int psid = (int)r.ReadU32();
                            if (psid < 0 || psid >= BrovVulkStructMeta.PNext.Length || !BrovVulkStructMeta.PNext[psid])
                                throw new InvalidOperationException("BrovVulk generic: pNext sid not allowed.");
                            st.EnterChain();
                            IntPtr node = Rebuild(psid, r, st);
                            st.LeaveChain();
                            CheckedSType(*(uint*)node, psid);
                            if (!BrovVulkStructMeta.Repeatable[psid])
                            {
                                for (byte* later = *(byte**)((byte*)node + 8); later != null; later = *(byte**)(later + 8))
                                {
                                    if (*(uint*)later == *(uint*)node)
                                        throw new InvalidOperationException("BrovVulk generic: a pNext chain repeats a structure.");
                                }
                            }
                            *(IntPtr*)fp = node;
                        }
                        else *(IntPtr*)fp = IntPtr.Zero;
                        break;
                    }
                    case BvkMK.Ignore:
                        break;
                }
            }

            if (sid == BrovVulkStructMeta.DescriptorBufferInfoSid)
                st.CheckBufferRange(*(IntPtr*)(dst + BrovVulkStructMeta.DescriptorBufferInfoBuffer),
                                    *(ulong*)(dst + BrovVulkStructMeta.DescriptorBufferInfoOffset),
                                    *(ulong*)(dst + BrovVulkStructMeta.DescriptorBufferInfoRange));
            else if (sid == SamplerCreateInfoSid)
                CheckSamplerBorderColor(dst);
            else if ((sid == BarrierSid || sid == Barrier2Sid) && BrovVulkWsi.Spatial)
                st.Wsi.Barrier(dst, sid == Barrier2Sid);
            else if (sid == ImageCreateInfoSid)
                CheckImageCreateInfo(st, dst);
            else if (sid == ImageViewCreateInfoSid)
                st.CheckImageView(dst);
            else if (sid == PipelineLayoutSid)
                st.CheckPipelineLayout(dst);
            else if (ColorCounts[sid] != 0)
                st.CheckColorCount(*(uint*)(dst + ColorCounts[sid]));
            else if (sid == GraphicsPipelineSid)
                st.CheckSubpass(*(IntPtr*)(dst + GraphicsPipelinePass), *(uint*)(dst + GraphicsPipelineSubpass));
            else if (sid == BufferViewCreateInfoSid)
                st.CheckBufferSpanOrRest(*(IntPtr*)(dst + BufferViewBuffer), *(ulong*)(dst + BufferViewOffset), *(ulong*)(dst + BufferViewRange));
            else if (sid == BrovVulkStructMeta.SpecializationInfoSid)
                CheckSpecializationInfo(dst);
            // Zero selects the device's forced robustness settings.
            else if (sid == PipelineRobustnessSid && (st.DeviceStandIns(st.CallDevice) & VulkanStandIns.HostCpuDeviceBit) != 0)
                new Span<byte>((void*)(dst + PipelineRobustnessBehaviours), PipelineRobustnessBehavioursEnd - PipelineRobustnessBehaviours).Clear();
        }

        private static void CheckSpecializationInfo(IntPtr info)
        {
            uint count = *(uint*)(info + SpecializationEntryCount);
            byte* entries = *(byte**)(info + SpecializationEntries);
            ulong dataSize = *(ulong*)(info + SpecializationDataSize);

            for (uint k = 0; k < count; k++)
            {
                byte* entry = entries + (long)k * SpecializationMapEntrySize;
                ulong offset = *(uint*)(entry + SpecializationEntryOffset);
                ulong size = *(ulong*)(entry + SpecializationEntryBytes);
                if ((size != 1 && size != 2 && size != 4 && size != 8) || offset > dataSize || size > dataSize - offset)
                    throw new InvalidOperationException($"BrovVulk generic: a specialization entry of {size} bytes at {offset} outside the {dataSize} byte data.");
            }
        }

        // By struct id. No count is a struct's first member, so 0 marks a struct without one.
        private static int[] ColorCountMembers(params (int SType, string Member)[] members)
        {
            int[] counts = new int[BrovVulkStructMeta.STypes.Length];
            foreach ((int sType, string member) in members)
            {
                int sid = Array.IndexOf(BrovVulkStructMeta.STypes, (uint)sType);
                if (sid >= 0 && BrovVulkLayout.MemberOffset.TryGetValue(member, out int offset))
                    counts[sid] = offset;
            }
            return counts;
        }

        // VUID-VkImageCreateInfo-mipLevels-00947 and -00958.
        private static void CheckImageCreateInfo(GenState st, IntPtr info)
        {
            uint largest = Math.Max(*(uint*)(info + VkOffsets.ImageWidth), Math.Max(*(uint*)(info + VkOffsets.ImageHeight), *(uint*)(info + VkOffsets.ImageDepth)));
            uint levels = *(uint*)(info + VkOffsets.ImageMipLevels);
            if (levels == 0 || levels > 32 - (uint)BitOperations.LeadingZeroCount(largest))
                throw new InvalidOperationException($"BrovVulk generic: {levels} mip levels do not fit the image extent.");

            if (!st.TryGetDevicePhysical(st.CallDevice, out IntPtr physicalDevice) || !VulkanStandIns.ImageExtentFits(physicalDevice, info))
                throw new InvalidOperationException("BrovVulk generic: the image extent is past what the device creates.");
        }

        // Some drivers read borderColor even when no address mode uses it.
        private static void CheckSamplerBorderColor(IntPtr info)
        {
            int color = *(int*)(info + SamplerBorderColor);
            if (color is >= BrovVulkConstants.VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK and <= BrovVulkConstants.VK_BORDER_COLOR_INT_OPAQUE_WHITE
                or BrovVulkConstants.VK_BORDER_COLOR_FLOAT_CUSTOM_EXT or BrovVulkConstants.VK_BORDER_COLOR_INT_CUSTOM_EXT)
                return;

            const int ClampToBorder = BrovVulkConstants.VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_BORDER;
            if (*(int*)(info + SamplerAddressModeU) == ClampToBorder || *(int*)(info + SamplerAddressModeV) == ClampToBorder
                || *(int*)(info + SamplerAddressModeW) == ClampToBorder)
                throw new InvalidOperationException($"BrovVulk generic: border color {color} is not a VkBorderColor.");

            *(int*)(info + SamplerBorderColor) = BrovVulkConstants.VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK;
        }

        public static void WritebackBody(int sid, GenBuf w, IntPtr src)
        {
            int[] Padding = BrovVulkStructMeta.Padding[sid];
            if (Padding != null)
            {
                for (int pi = 0; pi < Padding.Length; pi += 2)
                    new Span<byte>((void*)(src + Padding[pi]), Padding[pi + 1]).Clear();
            }

            BvkM[] Members = BrovVulkStructMeta.Members[sid];
            for (int mi = 0; mi < Members.Length; mi++)
            {
                ref readonly BvkM d = ref Members[mi];
                switch (d.Kind)
                {
                    case BvkMK.Scalar:
                        w.WriteBytesFrom(src + d.Offset, (uint)d.Size);
                        break;
                    case BvkMK.StructValue:
                        WritebackBody(d.Sub, w, src + d.Offset);
                        break;
                }
            }
        }
    }
}
