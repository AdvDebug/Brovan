#nullable enable
using System;
using System.IO;
using Brovan.Core.Settings;
using static Brovan.Core.Emulation.OS.Windows.BrovVulkConstants;
using static Brovan.Core.Emulation.OS.Windows.BrovVulkApi;
using static Brovan.Core.Emulation.OS.Windows.BrovVulkLayout;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed unsafe class BrovVulkUpscale : IDisposable
    {
        internal struct Target
        {
            internal IntPtr Image, Memory, View, Framebuffer;
        }

        internal struct Frame
        {
            public IntPtr Image, Memory, InputView, OutputView, Framebuffer, Commands, Ready;
            public IntPtr PresentQueue, RetirementFence;
            public bool Acquired;
            public Target Enlarged;
        }

        internal readonly IntPtr Device;
        internal readonly uint Family, Width, Height;
        internal Frame[] Frames = Array.Empty<Frame>();
        internal long Bytes;
        internal bool Held, Unheld, Succeeded;
        private readonly uint _outputWidth, _outputHeight;
        private IntPtr _sampler, _setLayout, _sets, _layout, _pass, _pipeline, _pool;
        private IntPtr _vertex, _fragment;
        private IntPtr _enlargePass, _sharpenPipeline, _sharpenModule;
        private long _available;

        internal BrovVulkUpscale(IntPtr device, uint family, uint width, uint height, uint outputWidth, uint outputHeight)
        {
            Device = device;
            Family = family;
            Width = width;
            Height = height;
            _outputWidth = outputWidth;
            _outputHeight = outputHeight;
        }

        internal static UpscaleFilter ResolveFilter(UpscaleFilter requested, float scale, bool android)
        {
            if (!(scale > 0 && scale < 1))
                return UpscaleFilter.Auto;
            if (requested == UpscaleFilter.Auto && !android)
                return UpscaleFilter.Edge;
            if (requested == UpscaleFilter.Fsr && scale < 0.5f)
                return UpscaleFilter.Bilinear;
            return requested;
        }

        internal void Acquire(uint index)
        {
            if (index < Frames.Length)
                Frames[index].Acquired = true;
        }

        internal void Release(uint index, IntPtr queue)
        {
            ref Frame frame = ref Frames[index];
            frame.Acquired = false;
            if (queue != IntPtr.Zero)
                frame.PresentQueue = queue;
        }

        internal static int MarkQueue(GenState st, IntPtr device, IntPtr queue, out IntPtr marker)
        {
            marker = IntPtr.Zero;
            IntPtr fence = IntPtr.Zero;
            IntPtr info = st.Alloc(StructSize["VkFenceCreateInfo"]);
            *(int*)info = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
            int result = vkCreateFence(device, info, IntPtr.Zero, (IntPtr)(&fence));
            if (result != VK_SUCCESS)
                return result;
            result = vkQueueSubmit(queue, 0, IntPtr.Zero, fence);
            if (result == VK_SUCCESS)
                marker = fence;
            else
                vkDestroyFence(device, fence, IntPtr.Zero);
            return result;
        }

        internal void MarkRetirement(GenState st)
        {
            foreach (ref Frame frame in Frames.AsSpan())
            {
                if (frame.PresentQueue == IntPtr.Zero)
                    continue;
                int result = MarkQueue(st, Device, frame.PresentQueue, out frame.RetirementFence);
                if (result == VK_ERROR_DEVICE_LOST)
                    Idle(IntPtr.Zero, true);
                if (result != VK_SUCCESS)
                    return;
            }
        }

        internal bool Idle(IntPtr completedQueue, bool deviceIdle = false)
        {
            bool idle = true;
            foreach (ref Frame frame in Frames.AsSpan())
            {
                if (deviceIdle || frame.PresentQueue == completedQueue
                    || (frame.RetirementFence != IntPtr.Zero && vkGetFenceStatus(Device, frame.RetirementFence) is VK_SUCCESS or VK_ERROR_DEVICE_LOST))
                    frame.PresentQueue = IntPtr.Zero;
                idle &= frame.PresentQueue == IntPtr.Zero;
            }
            return idle;
        }

        internal readonly struct Info
        {
            private readonly string _type;
            internal readonly IntPtr Ptr;

            internal Info(GenState st, string type, int tag = 0, int count = 1)
            {
                _type = type;
                Ptr = st.Alloc(StructSize[type] * count);
                if (tag != 0)
                    *(int*)Ptr = tag;
            }

            private Info(string type, IntPtr ptr)
            {
                _type = type;
                Ptr = ptr;
            }

            internal Info Next => new Info(_type, Ptr + StructSize[_type]);
            internal IntPtr Field(string name) => Ptr + MemberOffset[_type + "." + name];
            internal void Set(string name, int value) => *(int*)Field(name) = value;
            internal void Set(string name, uint value) => *(uint*)Field(name) = value;
            internal void Set(string name, IntPtr value) => *(IntPtr*)Field(name) = value;
            internal void Extent(string name, uint width, uint height)
            {
                IntPtr extent = Field(name);
                *(uint*)(extent + MemberOffset["VkExtent2D.width"]) = width;
                *(uint*)(extent + MemberOffset["VkExtent2D.height"]) = height;
            }
        }

        internal int Create(GenState st, IntPtr physical, IntPtr swapchain, IntPtr create, long available)
        {
            _available = available;
            uint count = 0;
            int result = vkGetSwapchainImagesKHR(Device, swapchain, (IntPtr)(&count), IntPtr.Zero);
            if (result != VK_SUCCESS)
                return result;
            if (available <= 0 || count == 0 || (ulong)Width * Height > (ulong)available / 4 / count || count > MemoryBudget.VulkanRetiredReleases)
                return VK_ERROR_OUT_OF_DEVICE_MEMORY;

            IntPtr images = st.Alloc(BrovVulkGenStruct.CheckedBytes(count, IntPtr.Size));
            result = vkGetSwapchainImagesKHR(Device, swapchain, (IntPtr)(&count), images);
            if (result != VK_SUCCESS)
                return result;
            Frames = new Frame[count];
            int format = *(int*)(create + MemberOffset["VkSwapchainCreateInfoKHR.imageFormat"]);
            uint usage = *(uint*)(create + MemberOffset["VkSwapchainCreateInfoKHR.imageUsage"]);
            uint flags = *(uint*)(create + MemberOffset["VkSwapchainCreateInfoKHR.flags"]);
            uint[] types = VulkanStandIns.Gaps(physical).MemoryTypeFlags;
            result = CreatePipeline(st, format, CanSharpen(format, *(int*)(create + MemberOffset["VkSwapchainCreateInfoKHR.imageColorSpace"])), count, types);
            if (result != VK_SUCCESS)
                return result;

            for (int i = 0; i < Frames.Length; i++)
            {
                result = CreateFrame(st, ref Frames[i], ((IntPtr*)images)[i], create, types, format, usage, flags);
                if (result != VK_SUCCESS)
                    return result;
            }
            return VK_SUCCESS;
        }

        internal bool Sharpened => Frames.Length != 0 && Frames[0].Enlarged.Framebuffer != IntPtr.Zero;

        // RCAS works on perceptual values from 0 to 1.
        private bool CanSharpen(int format, int colorSpace)
        {
            if (BrovVulkWsi.Filter != UpscaleFilter.Fsr || colorSpace != VK_COLOR_SPACE_SRGB_NONLINEAR_KHR
                || format is not (VK_FORMAT_B8G8R8A8_UNORM or VK_FORMAT_B8G8R8A8_SRGB or VK_FORMAT_R8G8B8A8_UNORM or VK_FORMAT_R8G8B8A8_SRGB
                    or VK_FORMAT_A2B10G10R10_UNORM_PACK32 or VK_FORMAT_A2R10G10B10_UNORM_PACK32))
                return false;

            long bytes = ((long)Width * Height + (long)_outputWidth * _outputHeight) * Frames.Length * 4;
            // A recreated chain lives beside the old one until the program destroys that.
            return bytes <= MemoryBudget.VulkanUpscaleBytes / 2 && bytes <= _available;
        }

        private int CreateEnlarged(GenState st, uint[] types)
        {
            // The 8 bits of an sRGB format are not enough for the square roots that the shader writes.
            const int format = VK_FORMAT_A2B10G10R10_UNORM_PACK32;
            long before = Bytes;
            int result = MakePass(st, format, VK_IMAGE_LAYOUT_GENERAL, out _enlargePass);
            for (int i = 0; i < Frames.Length && result == VK_SUCCESS; i++)
            {
                ref Target target = ref Frames[i].Enlarged;
                result = CreateTarget(st, types, format, ref target);
            }
            if (result is VK_SUCCESS or VK_ERROR_DEVICE_LOST)
                return result;

            foreach (ref Frame frame in Frames.AsSpan())
            {
                DestroyTarget(frame.Enlarged);
                frame.Enlarged = default;
            }
            Bytes = before;
            return VK_SUCCESS;
        }

        private int TakeMemory(GenState st, Info requirements, uint[] types, out IntPtr memory)
        {
            memory = IntPtr.Zero;
            uint mask = *(uint*)requirements.Field("memoryTypeBits");
            int type = -1;
            for (int i = 0; i < types.Length; i++)
            {
                if ((mask & (1u << i)) == 0 || (types[i] & (VK_MEMORY_PROPERTY_LAZILY_ALLOCATED_BIT | VK_MEMORY_PROPERTY_PROTECTED_BIT)) != 0)
                    continue;
                type = i;
                if ((types[i] & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT) != 0)
                    break;
            }
            ulong size = *(ulong*)requirements.Field("size");
            if (type < 0 || size > (ulong)(_available - Bytes))
                return VK_ERROR_OUT_OF_DEVICE_MEMORY;
            Info allocate = new(st, "VkMemoryAllocateInfo", VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO);
            *(ulong*)allocate.Field("allocationSize") = size;
            allocate.Set("memoryTypeIndex", type);
            IntPtr handle = IntPtr.Zero;
            int result = vkAllocateMemory(Device, allocate.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            if (result == VK_SUCCESS)
            {
                memory = handle;
                Bytes += (long)size;
            }
            return result;
        }

        private int CreateTarget(GenState st, uint[] types, int format, ref Target target)
        {
            Info image = new(st, "VkImageCreateInfo", VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO);
            image.Set("imageType", VK_IMAGE_TYPE_2D);
            image.Set("format", format);
            image.Extent("extent", _outputWidth, _outputHeight);
            *(uint*)(image.Field("extent") + MemberOffset["VkExtent3D.depth"]) = 1;
            image.Set("mipLevels", 1);
            image.Set("arrayLayers", 1);
            image.Set("samples", VK_SAMPLE_COUNT_1_BIT);
            image.Set("usage", VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_SAMPLED_BIT);
            IntPtr handle = IntPtr.Zero;
            int result = vkCreateImage(Device, image.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            if (result != VK_SUCCESS)
                return result;
            target.Image = handle;
            Info requirements = new(st, "VkMemoryRequirements");
            vkGetImageMemoryRequirements(Device, target.Image, requirements.Ptr);
            result = TakeMemory(st, requirements, types, out target.Memory);
            if (result == VK_SUCCESS)
                result = vkBindImageMemory(Device, target.Image, target.Memory, 0);
            if (result == VK_SUCCESS)
                result = MakeView(st, target.Image, format, out target.View);
            if (result == VK_SUCCESS)
                result = MakeFramebuffer(st, _enlargePass, target.View, out target.Framebuffer);
            return result;
        }

        private void DestroyTarget(in Target target)
        {
            vkDestroyFramebuffer(Device, target.Framebuffer, IntPtr.Zero);
            vkDestroyImageView(Device, target.View, IntPtr.Zero);
            vkDestroyImage(Device, target.Image, IntPtr.Zero);
            vkFreeMemory(Device, target.Memory, IntPtr.Zero);
        }

        private int MakeView(GenState st, IntPtr image, int format, out IntPtr value)
        {
            Info view = new(st, "VkImageViewCreateInfo", VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO);
            view.Set("viewType", VK_IMAGE_VIEW_TYPE_2D);
            view.Set("format", format);
            view.Set("image", image);
            IntPtr range = view.Field("subresourceRange");
            *(int*)(range + MemberOffset["VkImageSubresourceRange.aspectMask"]) = VK_IMAGE_ASPECT_COLOR_BIT;
            *(int*)(range + MemberOffset["VkImageSubresourceRange.levelCount"]) = 1;
            *(int*)(range + MemberOffset["VkImageSubresourceRange.layerCount"]) = 1;
            IntPtr handle = IntPtr.Zero;
            int result = vkCreateImageView(Device, view.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            value = result == VK_SUCCESS ? handle : IntPtr.Zero;
            return result;
        }

        private int MakeFramebuffer(GenState st, IntPtr pass, IntPtr view, out IntPtr value)
        {
            Info info = new(st, "VkFramebufferCreateInfo", VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO);
            info.Set("renderPass", pass);
            info.Set("attachmentCount", 1);
            info.Set("pAttachments", (IntPtr)(&view));
            info.Set("width", _outputWidth);
            info.Set("height", _outputHeight);
            info.Set("layers", 1);
            IntPtr handle = IntPtr.Zero;
            int result = vkCreateFramebuffer(Device, info.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            value = result == VK_SUCCESS ? handle : IntPtr.Zero;
            return result;
        }

        private int CreateFrame(GenState st, ref Frame frame, IntPtr output, IntPtr create, uint[] types, int format, uint usage, uint flags)
        {
            Info image = new(st, "VkImageCreateInfo", VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO);
            image.Set("imageType", VK_IMAGE_TYPE_2D);
            image.Set("format", format);
            image.Extent("extent", Width, Height);
            *(uint*)(image.Field("extent") + MemberOffset["VkExtent3D.depth"]) = 1;
            image.Set("mipLevels", 1);
            image.Set("arrayLayers", 1);
            image.Set("samples", VK_SAMPLE_COUNT_1_BIT);
            image.Set("usage", usage | VK_IMAGE_USAGE_SAMPLED_BIT);
            image.Set("sharingMode", *(int*)(create + MemberOffset["VkSwapchainCreateInfoKHR.imageSharingMode"]));
            image.Set("queueFamilyIndexCount", *(uint*)(create + MemberOffset["VkSwapchainCreateInfoKHR.queueFamilyIndexCount"]));
            image.Set("pQueueFamilyIndices", *(IntPtr*)(create + MemberOffset["VkSwapchainCreateInfoKHR.pQueueFamilyIndices"]));
            if ((flags & VK_SWAPCHAIN_CREATE_MUTABLE_FORMAT_BIT_KHR) != 0)
                image.Set("flags", VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT | VK_IMAGE_CREATE_EXTENDED_USAGE_BIT);
            IntPtr handle = IntPtr.Zero;
            int result = vkCreateImage(Device, image.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            if (result != VK_SUCCESS)
                return result;
            frame.Image = handle;

            Info requirements = new(st, "VkMemoryRequirements");
            vkGetImageMemoryRequirements(Device, frame.Image, requirements.Ptr);
            result = TakeMemory(st, requirements, types, out frame.Memory);
            if (result != VK_SUCCESS)
                return result;
            result = vkBindImageMemory(Device, frame.Image, frame.Memory, 0);
            if (result != VK_SUCCESS)
                return result;

            result = MakeView(st, frame.Image, format, out frame.InputView);
            if (result == VK_SUCCESS)
                result = MakeView(st, output, format, out frame.OutputView);
            if (result == VK_SUCCESS)
                result = MakeFramebuffer(st, _pass, frame.OutputView, out frame.Framebuffer);
            if (result != VK_SUCCESS)
                return result;
            Info semaphore = new(st, "VkSemaphoreCreateInfo", VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO);
            result = vkCreateSemaphore(Device, semaphore.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            if (result != VK_SUCCESS)
                return result;
            frame.Ready = handle;
            return Record(st, ref frame);
        }

        private int MakeSet(GenState st, IntPtr view, out IntPtr descriptor)
        {
            descriptor = IntPtr.Zero;
            Info allocate = new(st, "VkDescriptorSetAllocateInfo", VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO);
            allocate.Set("descriptorPool", _sets);
            allocate.Set("descriptorSetCount", 1);
            IntPtr setLayout = _setLayout;
            allocate.Set("pSetLayouts", (IntPtr)(&setLayout));
            IntPtr set = IntPtr.Zero;
            int result = vkAllocateDescriptorSets(Device, allocate.Ptr, (IntPtr)(&set));
            if (result != VK_SUCCESS)
                return result;
            descriptor = set;
            Info source = new(st, "VkDescriptorImageInfo");
            source.Set("sampler", _sampler);
            source.Set("imageView", view);
            source.Set("imageLayout", VK_IMAGE_LAYOUT_GENERAL);
            Info write = new(st, "VkWriteDescriptorSet", VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET);
            write.Set("dstSet", set);
            write.Set("descriptorCount", 1);
            write.Set("descriptorType", VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER);
            write.Set("pImageInfo", source.Ptr);
            vkUpdateDescriptorSets(Device, 1, write.Ptr, 0, IntPtr.Zero);
            return VK_SUCCESS;
        }

        private int Record(GenState st, ref Frame frame)
        {
            IntPtr enlarged = IntPtr.Zero;
            int result = MakeSet(st, frame.InputView, out IntPtr source);
            if (result == VK_SUCCESS && Sharpened)
                result = MakeSet(st, frame.Enlarged.View, out enlarged);
            if (result != VK_SUCCESS)
                return result;
            Info commands = new(st, "VkCommandBufferAllocateInfo", VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO);
            commands.Set("commandPool", _pool);
            commands.Set("commandBufferCount", 1);
            IntPtr cmd = IntPtr.Zero;
            result = vkAllocateCommandBuffers(Device, commands.Ptr, (IntPtr)(&cmd));
            if (result != VK_SUCCESS)
                return result;
            frame.Commands = cmd;
            Info begin = new(st, "VkCommandBufferBeginInfo", VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO);
            begin.Set("flags", VK_COMMAND_BUFFER_USAGE_SIMULTANEOUS_USE_BIT);
            result = vkBeginCommandBuffer(cmd, begin.Ptr);
            if (result != VK_SUCCESS)
                return result;
            if (Sharpened)
            {
                Draw(cmd, _enlargePass, frame.Enlarged.Framebuffer, source, _pipeline);
                Draw(cmd, _pass, frame.Framebuffer, enlarged, _sharpenPipeline);
            }
            else
                Draw(cmd, _pass, frame.Framebuffer, source, _pipeline);
            return vkEndCommandBuffer(cmd);
        }

        private void Draw(IntPtr cmd, IntPtr renderPass, IntPtr framebuffer, IntPtr set, IntPtr pipeline)
        {
            int passSize = StructSize["VkRenderPassBeginInfo"];
            byte* pass = stackalloc byte[passSize];
            new Span<byte>(pass, passSize).Clear();
            *(int*)pass = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
            *(IntPtr*)(pass + MemberOffset["VkRenderPassBeginInfo.renderPass"]) = renderPass;
            *(IntPtr*)(pass + MemberOffset["VkRenderPassBeginInfo.framebuffer"]) = framebuffer;
            byte* extent = pass + MemberOffset["VkRenderPassBeginInfo.renderArea"] + MemberOffset["VkRect2D.extent"];
            *(uint*)(extent + MemberOffset["VkExtent2D.width"]) = _outputWidth;
            *(uint*)(extent + MemberOffset["VkExtent2D.height"]) = _outputHeight;
            vkCmdBeginRenderPass(cmd, (IntPtr)pass, VK_SUBPASS_CONTENTS_INLINE);
            vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipeline);
            vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, _layout, 0, 1, (IntPtr)(&set), 0, IntPtr.Zero);
            vkCmdDraw(cmd, 3, 1, 0, 0);
            vkCmdEndRenderPass(cmd);
        }

        private int CreatePipeline(GenState st, int format, bool sharpen, uint count, uint[] types)
        {
            Info pool = new(st, "VkCommandPoolCreateInfo", VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO);
            pool.Set("queueFamilyIndex", Family);
            IntPtr handle = IntPtr.Zero;
            int result = vkCreateCommandPool(Device, pool.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            if (result != VK_SUCCESS)
                return result;
            _pool = handle;

            Info sampler = new(st, "VkSamplerCreateInfo", VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO);
            sampler.Set("minFilter", VK_FILTER_LINEAR);
            sampler.Set("magFilter", VK_FILTER_LINEAR);
            sampler.Set("addressModeU", VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE);
            sampler.Set("addressModeV", VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE);
            sampler.Set("addressModeW", VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE);
            result = vkCreateSampler(Device, sampler.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            if (result != VK_SUCCESS)
                return result;
            _sampler = handle;

            Info binding = new(st, "VkDescriptorSetLayoutBinding");
            binding.Set("descriptorType", VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER);
            binding.Set("descriptorCount", 1);
            binding.Set("stageFlags", VK_SHADER_STAGE_FRAGMENT_BIT);
            Info set = new(st, "VkDescriptorSetLayoutCreateInfo", VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO);
            set.Set("bindingCount", 1);
            set.Set("pBindings", binding.Ptr);
            result = vkCreateDescriptorSetLayout(Device, set.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            if (result != VK_SUCCESS)
                return result;
            _setLayout = handle;
            IntPtr setLayout = handle;
            Info layout = new(st, "VkPipelineLayoutCreateInfo", VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO);
            layout.Set("setLayoutCount", 1);
            layout.Set("pSetLayouts", (IntPtr)(&setLayout));
            result = vkCreatePipelineLayout(Device, layout.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            if (result != VK_SUCCESS)
                return result;
            _layout = handle;

            Info size = new(st, "VkDescriptorPoolSize");
            size.Set("type", VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER);
            if (sharpen)
                count *= 2;
            size.Set("descriptorCount", count);
            Info descriptors = new(st, "VkDescriptorPoolCreateInfo", VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO);
            descriptors.Set("maxSets", count);
            descriptors.Set("poolSizeCount", 1);
            descriptors.Set("pPoolSizes", size.Ptr);
            result = vkCreateDescriptorPool(Device, descriptors.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            if (result != VK_SUCCESS)
                return result;
            _sets = handle;

            result = MakePass(st, format, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR, out _pass);
            if (result != VK_SUCCESS)
                return result;
            if (sharpen)
            {
                result = CreateEnlarged(st, types);
                if (result != VK_SUCCESS)
                    return result;
            }

            Info stages = new(st, "VkPipelineShaderStageCreateInfo", count: 2);
            result = Shader(st, stages, "upscale_vert", VK_SHADER_STAGE_VERTEX_BIT, out _vertex);
            if (result != VK_SUCCESS)
                return result;
            string fragment = BrovVulkWsi.Filter switch
            {
                UpscaleFilter.Auto or UpscaleFilter.Bilinear => "bilinear_frag",
                UpscaleFilter.Fsr => "fsr1_frag",
                _ => "upscale_frag",
            };
            result = Shader(st, stages.Next, fragment, VK_SHADER_STAGE_FRAGMENT_BIT, out _fragment);
            if (result != VK_SUCCESS)
                return result;
            if (BrovVulkWsi.Filter == UpscaleFilter.Fsr)
                SpecializeFsr(st, stages.Next, format);
            Info input = new(st, "VkPipelineVertexInputStateCreateInfo", VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO);
            Info assembly = new(st, "VkPipelineInputAssemblyStateCreateInfo", VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO);
            assembly.Set("topology", VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST);
            Info viewport = new(st, "VkViewport");
            *(float*)viewport.Field("width") = _outputWidth;
            *(float*)viewport.Field("height") = _outputHeight;
            *(float*)viewport.Field("maxDepth") = 1f;
            Info scissor = new(st, "VkRect2D");
            scissor.Extent("extent", _outputWidth, _outputHeight);
            Info view = new(st, "VkPipelineViewportStateCreateInfo", VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO);
            view.Set("viewportCount", 1);
            view.Set("pViewports", viewport.Ptr);
            view.Set("scissorCount", 1);
            view.Set("pScissors", scissor.Ptr);
            Info raster = new(st, "VkPipelineRasterizationStateCreateInfo", VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO);
            *(float*)raster.Field("lineWidth") = 1f;
            Info samples = new(st, "VkPipelineMultisampleStateCreateInfo", VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO);
            samples.Set("rasterizationSamples", VK_SAMPLE_COUNT_1_BIT);
            Info color = new(st, "VkPipelineColorBlendAttachmentState");
            color.Set("colorWriteMask", VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT | VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT);
            Info blend = new(st, "VkPipelineColorBlendStateCreateInfo", VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO);
            blend.Set("attachmentCount", 1);
            blend.Set("pAttachments", color.Ptr);
            Info pipeline = new(st, "VkGraphicsPipelineCreateInfo", VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO);
            pipeline.Set("stageCount", 2);
            pipeline.Set("pStages", stages.Ptr);
            pipeline.Set("pVertexInputState", input.Ptr);
            pipeline.Set("pInputAssemblyState", assembly.Ptr);
            pipeline.Set("pViewportState", view.Ptr);
            pipeline.Set("pRasterizationState", raster.Ptr);
            pipeline.Set("pMultisampleState", samples.Ptr);
            pipeline.Set("pColorBlendState", blend.Ptr);
            pipeline.Set("layout", _layout);
            pipeline.Set("renderPass", Sharpened ? _enlargePass : _pass);
            result = MakePipeline(st, pipeline, out _pipeline);
            if (result == VK_SUCCESS && Sharpened)
            {
                result = Shader(st, stages.Next, "rcas_frag", VK_SHADER_STAGE_FRAGMENT_BIT, out _sharpenModule);
                pipeline.Set("renderPass", _pass);
                if (result == VK_SUCCESS)
                    result = MakePipeline(st, pipeline, out _sharpenPipeline);
            }

            return result;
        }

        private int MakePipeline(GenState st, Info pipeline, out IntPtr value)
        {
            IntPtr handle = IntPtr.Zero;
            int result = vkCreateGraphicsPipelines(Device, st.PipelineCacheFor(Device, IntPtr.Zero), 1, pipeline.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            value = result == VK_SUCCESS ? handle : IntPtr.Zero;
            if (result == VK_SUCCESS)
                st.NoteCachedPipelines(Device, 1);
            return result;
        }

        private int MakePass(GenState st, int format, int finalLayout, out IntPtr value)
        {
            Info target = new(st, "VkAttachmentDescription");
            target.Set("format", format);
            target.Set("samples", VK_SAMPLE_COUNT_1_BIT);
            target.Set("loadOp", VK_ATTACHMENT_LOAD_OP_DONT_CARE);
            target.Set("storeOp", VK_ATTACHMENT_STORE_OP_STORE);
            target.Set("stencilLoadOp", VK_ATTACHMENT_LOAD_OP_DONT_CARE);
            target.Set("stencilStoreOp", VK_ATTACHMENT_STORE_OP_DONT_CARE);
            target.Set("finalLayout", finalLayout);
            Info reference = new(st, "VkAttachmentReference");
            reference.Set("layout", VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL);
            Info subpass = new(st, "VkSubpassDescription");
            subpass.Set("colorAttachmentCount", 1);
            subpass.Set("pColorAttachments", reference.Ptr);
            Info pass = new(st, "VkRenderPassCreateInfo", VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO);
            pass.Set("attachmentCount", 1);
            pass.Set("pAttachments", target.Ptr);
            pass.Set("subpassCount", 1);
            pass.Set("pSubpasses", subpass.Ptr);

            // The dependencies a render pass has by default do not wait for the last reader, and nothing can wait for the final layout.
            Info before = new(st, "VkSubpassDependency", 0, 2);
            before.Set("srcSubpass", uint.MaxValue);
            before.Set("srcStageMask", VK_PIPELINE_STAGE_ALL_COMMANDS_BIT);
            before.Set("srcAccessMask", VK_ACCESS_MEMORY_WRITE_BIT);
            before.Set("dstStageMask", VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT | VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT);
            before.Set("dstAccessMask", VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT);
            Info after = before.Next;
            after.Set("dstSubpass", uint.MaxValue);
            after.Set("srcStageMask", VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT);
            after.Set("srcAccessMask", VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT);
            after.Set("dstStageMask", VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT);
            after.Set("dstAccessMask", VK_ACCESS_SHADER_READ_BIT);
            pass.Set("dependencyCount", 2);
            pass.Set("pDependencies", before.Ptr);
            IntPtr handle = IntPtr.Zero;
            int result = vkCreateRenderPass(Device, pass.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            value = result == VK_SUCCESS ? handle : IntPtr.Zero;
            return result;
        }

        private void SpecializeFsr(GenState st, Info stage, int format)
        {
            const int count = 6;
            IntPtr data = st.Alloc(count * sizeof(uint));
            uint* values = (uint*)data;
            values[0] = Width;
            values[1] = Height;
            values[2] = _outputWidth;
            values[3] = _outputHeight;
            values[4] = format is VK_FORMAT_R8G8B8A8_SRGB or VK_FORMAT_B8G8R8A8_SRGB ? 1u : 0u;
            values[5] = Sharpened ? 1u : 0u;
            Info entries = new(st, "VkSpecializationMapEntry", count: count);
            Info entry = entries;
            for (int i = 0; i < count; i++, entry = entry.Next)
            {
                entry.Set("constantID", i);
                entry.Set("offset", i * sizeof(uint));
                entry.Set("size", (IntPtr)sizeof(uint));
            }
            Info constants = new(st, "VkSpecializationInfo");
            constants.Set("mapEntryCount", count);
            constants.Set("pMapEntries", entries.Ptr);
            constants.Set("dataSize", (IntPtr)(count * sizeof(uint)));
            constants.Set("pData", data);
            stage.Set("pSpecializationInfo", constants.Ptr);
        }

        private int Shader(GenState st, Info stage, string name, int kind, out IntPtr module)
        {
            module = IntPtr.Zero;
            using Stream? code = typeof(BrovVulkUpscale).Assembly.GetManifestResourceStream("VulkanImpls." + name + ".spv");
            if (code == null)
                return VK_ERROR_INITIALIZATION_FAILED;
            IntPtr words = st.Alloc((int)code.Length);
            code.ReadExactly(new Span<byte>((void*)words, (int)code.Length));
            Info info = new(st, "VkShaderModuleCreateInfo", VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO);
            info.Set("codeSize", (IntPtr)code.Length);
            info.Set("pCode", words);
            IntPtr handle = IntPtr.Zero;
            int result = vkCreateShaderModule(Device, info.Ptr, IntPtr.Zero, (IntPtr)(&handle));
            if (result != VK_SUCCESS)
                return result;
            module = handle;
            IntPtr entry = st.Alloc(5);
            "main\0"u8.CopyTo(new Span<byte>((void*)entry, 5));
            stage.Set("sType", VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO);
            stage.Set("stage", kind);
            stage.Set("module", handle);
            stage.Set("pName", entry);
            return result;
        }

        public void Dispose()
        {
            vkDestroyCommandPool(Device, _pool, IntPtr.Zero);
            vkDestroyDescriptorPool(Device, _sets, IntPtr.Zero);
            foreach (Frame frame in Frames)
            {
                vkDestroyFence(Device, frame.RetirementFence, IntPtr.Zero);
                vkDestroySemaphore(Device, frame.Ready, IntPtr.Zero);
                vkDestroyFramebuffer(Device, frame.Framebuffer, IntPtr.Zero);
                vkDestroyImageView(Device, frame.OutputView, IntPtr.Zero);
                vkDestroyImageView(Device, frame.InputView, IntPtr.Zero);
                vkDestroyImage(Device, frame.Image, IntPtr.Zero);
                vkFreeMemory(Device, frame.Memory, IntPtr.Zero);
                DestroyTarget(frame.Enlarged);
            }
            vkDestroyPipeline(Device, _sharpenPipeline, IntPtr.Zero);
            vkDestroyShaderModule(Device, _sharpenModule, IntPtr.Zero);
            vkDestroyRenderPass(Device, _enlargePass, IntPtr.Zero);
            vkDestroyPipeline(Device, _pipeline, IntPtr.Zero);
            vkDestroyShaderModule(Device, _vertex, IntPtr.Zero);
            vkDestroyShaderModule(Device, _fragment, IntPtr.Zero);
            vkDestroyRenderPass(Device, _pass, IntPtr.Zero);
            vkDestroyPipelineLayout(Device, _layout, IntPtr.Zero);
            vkDestroyDescriptorSetLayout(Device, _setLayout, IntPtr.Zero);
            vkDestroySampler(Device, _sampler, IntPtr.Zero);
        }
    }
}
