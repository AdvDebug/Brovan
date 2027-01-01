using System;
using System.Collections.Generic;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Settings;
using static Brovan.Core.Emulation.OS.Windows.BrovVulkConstants;
using static Brovan.Core.Emulation.OS.Windows.BrovVulkLayout;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed unsafe class BrovVulkWsi
    {
        internal readonly struct SwapchainPlan
        {
            public readonly IntPtr Surface;
            public readonly uint GuestFormat;
            public readonly uint HostFormat;
            public readonly bool HiddenTransform;
            public readonly bool ExtentDiffers;
            public readonly BrovVulkUpscale Upscale;

            public SwapchainPlan(IntPtr surface, uint guestFormat, uint hostFormat, bool hiddenTransform, bool extentDiffers, BrovVulkUpscale upscale)
            {
                Surface = surface;
                GuestFormat = guestFormat;
                HostFormat = hostFormat;
                HiddenTransform = hiddenTransform;
                ExtentDiffers = extentDiffers;
                Upscale = upscale;
            }

            public bool Substituted => GuestFormat != HostFormat;

            public bool SuboptimalExpected => HiddenTransform || ExtentDiffers;
        }

        private sealed class SurfaceState
        {
            public IntPtr PhysicalDevice;
            public uint[] Formats = Array.Empty<uint>();
            public uint[] PresentModes = Array.Empty<uint>();
            public bool HiddenTransform;
            public uint PresentFamily = uint.MaxValue;
        }

        public static float RenderScale { get; set; } = 1f;

        private readonly struct ImageFormat
        {
            public readonly IntPtr Swapchain;
            public readonly uint GuestFormat;
            public readonly uint HostFormat;

            public ImageFormat(IntPtr swapchain, uint guestFormat, uint hostFormat)
            {
                Swapchain = swapchain;
                GuestFormat = guestFormat;
                HostFormat = hostFormat;
            }
        }

        private const uint TransformIdentity = 0x1u;
        private const uint CompositeOpaque = 0x1u;
        private const uint CompositePreMultiplied = 0x2u;
        private const uint CompositePostMultiplied = 0x4u;
        private const uint CompositeInherit = 0x8u;
        private const uint UsageColorAttachment = 0x10u;
        private const uint PresentModeImmediate = 0u;
        private const uint PresentModeMailbox = 1u;
        private const uint PresentModeFifo = 2u;
        private const uint PresentModeFifoRelaxed = 3u;
        private const uint LayoutPresentSrc = 1000001002u;
        private const uint StructureTypeImageFormatList = 1000147000u;
        private const int Suboptimal = 1000001003;

        private const int MaxSurfaceFormats = 64;
        private const int MaxPresentModes = 16;

        private static readonly int CapsSize = BrovVulkLayout.StructSize["VkSurfaceCapabilitiesKHR"];
        private static readonly int CapsMinImageCount = BrovVulkLayout.MemberOffset["VkSurfaceCapabilitiesKHR.minImageCount"];
        private static readonly int CapsMaxImageCount = BrovVulkLayout.MemberOffset["VkSurfaceCapabilitiesKHR.maxImageCount"];
        private static readonly int CapsCurrentExtent = BrovVulkLayout.MemberOffset["VkSurfaceCapabilitiesKHR.currentExtent"];
        private static readonly int CapsMinImageExtent = BrovVulkLayout.MemberOffset["VkSurfaceCapabilitiesKHR.minImageExtent"];
        private static readonly int CapsMaxImageExtent = BrovVulkLayout.MemberOffset["VkSurfaceCapabilitiesKHR.maxImageExtent"];
        private static readonly int CapsMaxArrayLayers = BrovVulkLayout.MemberOffset["VkSurfaceCapabilitiesKHR.maxImageArrayLayers"];
        private static readonly int CapsSupportedTransforms = BrovVulkLayout.MemberOffset["VkSurfaceCapabilitiesKHR.supportedTransforms"];
        private static readonly int CapsCurrentTransform = BrovVulkLayout.MemberOffset["VkSurfaceCapabilitiesKHR.currentTransform"];
        private static readonly int CapsSupportedAlpha = BrovVulkLayout.MemberOffset["VkSurfaceCapabilitiesKHR.supportedCompositeAlpha"];
        private static readonly int CapsSupportedUsage = BrovVulkLayout.MemberOffset["VkSurfaceCapabilitiesKHR.supportedUsageFlags"];

        private static readonly int ExtentWidth = BrovVulkLayout.MemberOffset["VkExtent2D.width"];
        private static readonly int ExtentHeight = BrovVulkLayout.MemberOffset["VkExtent2D.height"];

        private static readonly int SurfaceFormatSize = BrovVulkLayout.StructSize["VkSurfaceFormatKHR"];
        private static readonly int SurfaceFormatFormat = BrovVulkLayout.MemberOffset["VkSurfaceFormatKHR.format"];
        private static readonly int SurfaceFormatColorSpace = BrovVulkLayout.MemberOffset["VkSurfaceFormatKHR.colorSpace"];

        private static readonly int Caps2Inner = BrovVulkLayout.MemberOffset["VkSurfaceCapabilities2KHR.surfaceCapabilities"];
        private static readonly int SurfaceInfo2Surface = BrovVulkLayout.MemberOffset["VkPhysicalDeviceSurfaceInfo2KHR.surface"];

        private static readonly int SwapPNext = BrovVulkLayout.MemberOffset["VkSwapchainCreateInfoKHR.pNext"];
        private static readonly int SwapSurface = BrovVulkLayout.MemberOffset["VkSwapchainCreateInfoKHR.surface"];
        private static readonly int SwapMinImageCount = BrovVulkLayout.MemberOffset["VkSwapchainCreateInfoKHR.minImageCount"];
        private static readonly int SwapImageFormat = BrovVulkLayout.MemberOffset["VkSwapchainCreateInfoKHR.imageFormat"];
        private static readonly int SwapColorSpace = BrovVulkLayout.MemberOffset["VkSwapchainCreateInfoKHR.imageColorSpace"];
        private static readonly int SwapImageExtent = BrovVulkLayout.MemberOffset["VkSwapchainCreateInfoKHR.imageExtent"];
        private static readonly int SwapArrayLayers = BrovVulkLayout.MemberOffset["VkSwapchainCreateInfoKHR.imageArrayLayers"];
        private static readonly int SwapImageUsage = BrovVulkLayout.MemberOffset["VkSwapchainCreateInfoKHR.imageUsage"];
        private static readonly int SwapPreTransform = BrovVulkLayout.MemberOffset["VkSwapchainCreateInfoKHR.preTransform"];
        private static readonly int SwapCompositeAlpha = BrovVulkLayout.MemberOffset["VkSwapchainCreateInfoKHR.compositeAlpha"];
        private static readonly int SwapPresentMode = BrovVulkLayout.MemberOffset["VkSwapchainCreateInfoKHR.presentMode"];
        private static readonly int SwapOldSwapchain = BrovVulkLayout.MemberOffset["VkSwapchainCreateInfoKHR.oldSwapchain"];

        private static readonly int ViewImage = BrovVulkLayout.MemberOffset["VkImageViewCreateInfo.image"];
        private static readonly int ViewFormat = BrovVulkLayout.MemberOffset["VkImageViewCreateInfo.format"];

        private static readonly int PassAttachmentCount = BrovVulkLayout.MemberOffset["VkRenderPassCreateInfo.attachmentCount"];
        private static readonly int PassAttachments = BrovVulkLayout.MemberOffset["VkRenderPassCreateInfo.pAttachments"];
        private static readonly int Pass2AttachmentCount = BrovVulkLayout.MemberOffset["VkRenderPassCreateInfo2.attachmentCount"];
        private static readonly int Pass2Attachments = BrovVulkLayout.MemberOffset["VkRenderPassCreateInfo2.pAttachments"];

        private static readonly int AttachmentSize = BrovVulkLayout.StructSize["VkAttachmentDescription"];
        private static readonly int AttachmentFormat = BrovVulkLayout.MemberOffset["VkAttachmentDescription.format"];
        private static readonly int AttachmentInitialLayout = BrovVulkLayout.MemberOffset["VkAttachmentDescription.initialLayout"];
        private static readonly int AttachmentFinalLayout = BrovVulkLayout.MemberOffset["VkAttachmentDescription.finalLayout"];
        private static readonly int Attachment2Size = BrovVulkLayout.StructSize["VkAttachmentDescription2"];
        private static readonly int Attachment2Format = BrovVulkLayout.MemberOffset["VkAttachmentDescription2.format"];
        private static readonly int Attachment2InitialLayout = BrovVulkLayout.MemberOffset["VkAttachmentDescription2.initialLayout"];
        private static readonly int Attachment2FinalLayout = BrovVulkLayout.MemberOffset["VkAttachmentDescription2.finalLayout"];

        private static readonly int FormatListCount = BrovVulkLayout.MemberOffset["VkImageFormatListCreateInfo.viewFormatCount"];
        private static readonly int FormatListFormats = BrovVulkLayout.MemberOffset["VkImageFormatListCreateInfo.pViewFormats"];

        private static readonly int AcquireSwapchain = BrovVulkLayout.MemberOffset["VkAcquireNextImageInfoKHR.swapchain"];
        private static readonly int PresentSwapchainCount = BrovVulkLayout.MemberOffset["VkPresentInfoKHR.swapchainCount"];
        private static readonly int PresentSwapchains = BrovVulkLayout.MemberOffset["VkPresentInfoKHR.pSwapchains"];

        private readonly Dictionary<IntPtr, SurfaceState> _surfaces = new Dictionary<IntPtr, SurfaceState>();
        private readonly Dictionary<IntPtr, SwapchainPlan> _swapchains = new Dictionary<IntPtr, SwapchainPlan>();
        private readonly Dictionary<IntPtr, List<IntPtr>> _swapchainImages = new Dictionary<IntPtr, List<IntPtr>>();
        private readonly Dictionary<IntPtr, ImageFormat> _imageFormats = new Dictionary<IntPtr, ImageFormat>();
        private int _expectedSuboptimal;

        private static readonly int SwapFlags = MemberOffset["VkSwapchainCreateInfoKHR.flags"];
        private static readonly int SubmitSize = StructSize["VkSubmitInfo"];
        private static readonly int BarrierImage = MemberOffset["VkImageMemoryBarrier.image"];
        private static readonly int BarrierOld = MemberOffset["VkImageMemoryBarrier.oldLayout"];
        private static readonly int BarrierNew = MemberOffset["VkImageMemoryBarrier.newLayout"];
        private static readonly int Barrier2Image = MemberOffset["VkImageMemoryBarrier2.image"];
        private static readonly int Barrier2Old = MemberOffset["VkImageMemoryBarrier2.oldLayout"];
        private static readonly int Barrier2New = MemberOffset["VkImageMemoryBarrier2.newLayout"];
        private static readonly int PresentIndices = MemberOffset["VkPresentInfoKHR.pImageIndices"];
        private static readonly int PresentWaitCount = MemberOffset["VkPresentInfoKHR.waitSemaphoreCount"];
        private static readonly int PresentWaits = MemberOffset["VkPresentInfoKHR.pWaitSemaphores"];
        private static readonly int SubmitWaitCount = MemberOffset["VkSubmitInfo.waitSemaphoreCount"];
        private static readonly int SubmitWaits = MemberOffset["VkSubmitInfo.pWaitSemaphores"];
        private static readonly int SubmitStages = MemberOffset["VkSubmitInfo.pWaitDstStageMask"];
        private static readonly int SubmitCommandCount = MemberOffset["VkSubmitInfo.commandBufferCount"];
        private static readonly int SubmitCommands = MemberOffset["VkSubmitInfo.pCommandBuffers"];
        private static readonly int SubmitSignalCount = MemberOffset["VkSubmitInfo.signalSemaphoreCount"];
        private static readonly int SubmitSignals = MemberOffset["VkSubmitInfo.pSignalSemaphores"];

        private readonly Dictionary<IntPtr, Dictionary<ulong, (IntPtr Device, IntPtr Pass)>> _variants = new();
        private int _variantCount;

        internal bool HasProxies => _proxies.Count != 0;

        internal bool IsScaled(IntPtr chain) => chain != IntPtr.Zero && _swapchains.TryGetValue(chain, out SwapchainPlan plan) && plan.Upscale != null;

        private readonly Dictionary<IntPtr, SwapchainPlan> _retiring = new();

        internal bool TryDeferDestroy(GenState st, uint command, string type, IntPtr device, IntPtr handle)
        {
            if (type == "VkSwapchainKHR" && IsScaled(handle))
                RetireChain(st, handle);
            if (st.Retire.TryDefer(command, type, device, handle))
                return true;
            ReleasePhysical(st, type, handle);
            return false;
        }

        private void RetireChain(GenState st, IntPtr handle)
        {
            SwapchainPlan plan = _swapchains[handle];
            _retiring.Add(handle, plan);
            if (!plan.Upscale.Idle(IntPtr.Zero))
            {
                st.Retire.Hold(plan.Upscale.Device, handle, "VkSwapchainKHR");
                st.Retire.Hold(plan.Upscale.Device, plan.Surface, "VkSurfaceKHR");
                plan.Upscale.Held = true;
                plan.Upscale.MarkRetirement(st);
            }
        }

        internal void ReleasePhysical(GenState st, string type, IntPtr handle)
        {
            if (type == "VkRenderPass")
                ReleasePass(handle);
            else if (type == "VkSwapchainKHR" && _retiring.Remove(handle, out SwapchainPlan plan))
            {
                ReleaseUpscale(plan.Upscale);
                if (plan.Upscale.Held)
                    st.Retire.Unhold(plan.Upscale.Device, IntPtr.Zero, null, [(plan.Surface, "VkSurfaceKHR")]);
            }
        }

        internal void Idle(GenState st, IntPtr device, IntPtr queue)
        {
            if (!HasProxies && _retiring.Count == 0)
                return;
            if (queue != IntPtr.Zero)
            {
                if (!_queues.TryGetValue(queue, out var owner))
                    return;
                device = owner.Device;
            }
            foreach (SwapchainPlan plan in _swapchains.Values)
                if (plan.Upscale?.Device == device)
                    plan.Upscale.Idle(queue, queue == IntPtr.Zero);
            if (_retiring.Count != 0)
            {
                foreach (SwapchainPlan plan in _retiring.Values)
                    if (plan.Upscale.Device == device)
                        plan.Upscale.Idle(queue, queue == IntPtr.Zero);
                st.Retire.Poll(st);
            }
        }

        internal bool Drain(GenState st, int timeoutMilliseconds)
        {
            if (!HasProxies && _retiring.Count == 0)
                return true;
            long deadline = Environment.TickCount64 + timeoutMilliseconds;
            foreach (IntPtr queue in new List<IntPtr>(_queues.Keys))
            {
                if (!_queues.TryGetValue(queue, out var owner))
                    continue;
                IntPtr device = owner.Device;
                int result = BrovVulkUpscale.MarkQueue(st, device, queue, out IntPtr fence);
                if (result == VK_SUCCESS)
                {
                    ulong left = (ulong)Math.Max(0, deadline - Environment.TickCount64) * 1_000_000ul;
                    result = BrovVulkApi.vkWaitForFences(device, 1, (IntPtr)(&fence), 1, left);
                    if (result != VK_SUCCESS && result != VK_ERROR_DEVICE_LOST)
                        return false;
                }
                BrovVulkApi.vkDestroyFence(device, fence, IntPtr.Zero);
                if (result != VK_SUCCESS && result != VK_ERROR_DEVICE_LOST)
                    return false;
                Idle(st, device, queue);
            }
            return true;
        }

        internal bool Retiring(IntPtr device)
        {
            foreach (SwapchainPlan plan in _retiring.Values)
                if (plan.Upscale.Device == device)
                    return true;
            return false;
        }

        // The guest destroyed this one, but the host still has it on the surface and takes a second one only as its successor.
        private void SucceedRetiring(GenState st, IntPtr device, IntPtr surface, IntPtr* old)
        {
            if (_retiring.Count != 0)
                st.Retire.Poll(st);
            foreach (var entry in _retiring)
            {
                if (*old != IntPtr.Zero)
                    break;
                if (entry.Value.Surface == surface && entry.Value.Upscale.Device == device && !entry.Value.Upscale.Succeeded)
                    *old = entry.Key;
            }

            if (*old != IntPtr.Zero && (_swapchains.TryGetValue(*old, out SwapchainPlan plan) || _retiring.TryGetValue(*old, out plan)) && plan.Upscale != null)
                plan.Upscale.Succeeded = true;
        }

        internal void PollRetirement(GenState st)
        {
            foreach (var entry in _retiring)
            {
                BrovVulkUpscale pass = entry.Value.Upscale;
                if (pass.Held && !pass.Unheld && pass.Idle(IntPtr.Zero))
                {
                    st.Retire.Unhold(pass.Device, IntPtr.Zero, null, [(entry.Key, "VkSwapchainKHR")]);
                    pass.Unheld = true;
                }
            }
        }

        internal void ReleaseDevice(IntPtr device)
        {
            ForgetQueues(device);
            foreach (var entry in _variants)
            {
                foreach (var variant in entry.Value.Values)
                {
                    if (variant.Device == device)
                        ReleasePass(entry.Key);
                    break;
                }
            }
            foreach (var entry in _swapchains)
            {
                if (entry.Value.Upscale?.Device != device)
                    continue;
                foreach (var frame in entry.Value.Upscale.Frames)
                    _proxies.Remove(frame.Image);
                ReleaseUpscale(entry.Value.Upscale);
                _swapchains.Remove(entry.Key);
            }
        }

        private void ForgetQueues(IntPtr device)
        {
            _families.Remove(device);
            foreach (var entry in _queues)
                if (entry.Value.Device == device)
                    _queues.Remove(entry.Key);
        }

        internal void DisposeResources()
        {
            foreach (var entry in _variants)
                ReleasePass(entry.Key);
            foreach (var entry in _swapchains)
                ReleaseUpscale(entry.Value.Upscale);
            _swapchains.Clear();
            _queues.Clear();
        }

        internal void ReleasePass(IntPtr pass)
        {
            if (!_variants.Remove(pass, out var variants))
                return;
            foreach (var variant in variants.Values)
                BrovVulkApi.vkDestroyRenderPass(variant.Device, variant.Pass, IntPtr.Zero);
            _variantCount -= variants.Count;
        }

        internal IntPtr SelectPass(GenState st, IntPtr original, GenState.RenderPassShape shape, ulong mask)
        {
            if (!_variants.TryGetValue(original, out var variants))
                _variants.Add(original, variants = new());
            if (variants.TryGetValue(mask, out var found))
                return found.Pass;
            bool version2 = shape.Version2;
            int stride = version2 ? Attachment2Size : AttachmentSize;
            int offset = version2 ? Pass2Attachments : PassAttachments;
            int size = StructSize[version2 ? "VkRenderPassCreateInfo2" : "VkRenderPassCreateInfo"];
            int bytes = BrovVulkGenStruct.CheckedBytes(shape.Attachments, stride);
            IntPtr info = st.Alloc(size);
            Buffer.MemoryCopy((void*)shape.CreateInfo, (void*)info, size, size);
            IntPtr attachments = st.Alloc(bytes);
            Buffer.MemoryCopy(*(void**)(info + offset), (void*)attachments, bytes, bytes);
            *(IntPtr*)(info + offset) = attachments;
            bool changed = false;
            ulong remaining = mask;
            for (int i = 0; remaining != 0; i++, remaining >>= 1)
            {
                if ((remaining & 1) == 0)
                    continue;
                IntPtr attachment = attachments + i * stride;
                IntPtr initial = attachment + (version2 ? Attachment2InitialLayout : AttachmentInitialLayout);
                IntPtr final = attachment + (version2 ? Attachment2FinalLayout : AttachmentFinalLayout);
                changed |= *(uint*)initial == LayoutPresentSrc || *(uint*)final == LayoutPresentSrc;
                TranslateLayout(initial);
                TranslateLayout(final);
            }
            if (!changed)
                return original;
            if (_variantCount >= MemoryBudget.VulkanRetiredReleases)
                throw new InvalidOperationException("BrovVulk: too many scaled render passes.");
            IntPtr device = st.CallDevice;
            IntPtr pass = IntPtr.Zero;
            int result = version2
                ? BrovVulkApi.vkCreateRenderPass2(device, info, IntPtr.Zero, (IntPtr)(&pass))
                : BrovVulkApi.vkCreateRenderPass(device, info, IntPtr.Zero, (IntPtr)(&pass));
            if (result != VK_SUCCESS)
                throw new InvalidOperationException($"BrovVulk: creating a scaled render pass returned {result}.");
            variants.Add(mask, (device, pass));
            _variantCount++;
            return pass;
        }

        private static readonly bool Stats = Environment.GetEnvironmentVariable("BROVVULK_UPSCALE_STATS") == "1";
        internal static UpscaleFilter Filter { get; set; }
        internal static bool Spatial => Brovan.Android.AndroidHost.IsActive ? Filter != UpscaleFilter.Auto : GuestDisplay.Scaled;
        private readonly Dictionary<IntPtr, (IntPtr Device, uint Family)> _queues = new();
        private readonly HashSet<IntPtr> _proxies = new();
        private long _imageBytes;

        internal void NoteQueue(IntPtr device, IntPtr queue, uint family)
        {
            if (Spatial && queue != IntPtr.Zero)
                _queues[queue] = (device, family);
        }

        private static uint FindPresentFamily(IntPtr physical, IntPtr surface)
        {
            uint family = uint.MaxValue;
            uint[] flags = VulkanStandIns.Gaps(physical).QueueFamilies;
            for (uint i = 0; i < flags.Length; i++)
            {
                uint supported = 0;
                if (BrovVulkApi.vkGetPhysicalDeviceSurfaceSupportKHR(physical, i, surface, (IntPtr)(&supported)) != VK_SUCCESS)
                    return uint.MaxValue;
                if (supported == 0)
                    continue;
                if (family != uint.MaxValue || (flags[i] & VK_QUEUE_GRAPHICS_BIT) == 0)
                    return uint.MaxValue;
                family = i;
            }
            return family;
        }

        private readonly Dictionary<IntPtr, List<uint>> _families = new();

        internal void NoteDevice(IntPtr device, IntPtr create)
        {
            if (!Spatial)
                return;
            List<uint> families = new();
            uint count = *(uint*)(create + MemberOffset["VkDeviceCreateInfo.queueCreateInfoCount"]);
            IntPtr queue = *(IntPtr*)(create + MemberOffset["VkDeviceCreateInfo.pQueueCreateInfos"]);
            for (uint i = 0; i < count; i++, queue += StructSize["VkDeviceQueueCreateInfo"])
            {
                if (*(uint*)(queue + MemberOffset["VkDeviceQueueCreateInfo.flags"]) != 0)
                    return;
                families.Add(*(uint*)(queue + MemberOffset["VkDeviceQueueCreateInfo.queueFamilyIndex"]));
            }
            _families[device] = families;
        }

        private uint PresentFamily(IntPtr device, IntPtr physical, IntPtr surface)
        {
            if (!_families.TryGetValue(device, out List<uint> created))
                return uint.MaxValue;
            uint[] flags = VulkanStandIns.Gaps(physical).QueueFamilies;
            foreach (uint family in created)
            {
                uint supported = 0;
                if (family >= flags.Length || (flags[family] & VK_QUEUE_GRAPHICS_BIT) == 0)
                    continue;
                if (BrovVulkApi.vkGetPhysicalDeviceSurfaceSupportKHR(physical, family, surface, (IntPtr)(&supported)) != VK_SUCCESS)
                    return uint.MaxValue;
                if (supported != 0)
                    return family;
            }
            return uint.MaxValue;
        }

        // An Android surface offers inherit alone.
        private static bool CanScale(SurfaceState state, byte* caps)
        {
            uint width = *(uint*)(caps + CapsCurrentExtent + ExtentWidth);
            uint height = *(uint*)(caps + CapsCurrentExtent + ExtentHeight);
            return state.PresentFamily != uint.MaxValue && width is > 1 and < uint.MaxValue && height is > 1 and < uint.MaxValue
                && (*(uint*)(caps + CapsSupportedUsage) & UsageColorAttachment) != 0
                && (*(uint*)(caps + CapsSupportedAlpha) & (CompositeOpaque | CompositeInherit)) != 0;
        }

        // An odd extent puts a sample at the centre for thin geometry.
        internal static uint SpatialAxis(uint pixels, float scale)
        {
            uint nearest = ScaleAxis(pixels, scale, 1) | 1u;
            return nearest < pixels || nearest == 1 ? nearest : nearest - 2;
        }

        private static void ScaleSurface(byte* caps)
        {
            SetExtent(caps, SpatialAxis(*(uint*)(caps + CapsCurrentExtent + ExtentWidth), RenderScale),
                SpatialAxis(*(uint*)(caps + CapsCurrentExtent + ExtentHeight), RenderScale));
        }

        // A program compares the surface with its window.
        private static void ShowGuestExtent(byte* caps)
        {
            uint width = *(uint*)(caps + CapsCurrentExtent + ExtentWidth);
            uint height = *(uint*)(caps + CapsCurrentExtent + ExtentHeight);
            if (width != uint.MaxValue && height != uint.MaxValue)
                SetExtent(caps, (uint)GuestDisplay.ToGuestX((int)width), (uint)GuestDisplay.ToGuestY((int)height));
        }

        internal static void ShowGuestRectangles(IntPtr rectangles, uint count)
        {
            if (!GuestDisplay.Scaled)
                return;

            // VkRect2D has the layout of an x, a y, a width and a height.
            int* values = (int*)rectangles;
            for (uint i = 0; i < count; i++, values += 4)
            {
                values[0] = GuestDisplay.ToGuestX(values[0]);
                values[1] = GuestDisplay.ToGuestY(values[1]);
                values[2] = GuestDisplay.ToGuestX(values[2]);
                values[3] = GuestDisplay.ToGuestY(values[3]);
            }
        }

        private static void SetExtent(byte* caps, uint width, uint height)
        {
            *(uint*)(caps + CapsCurrentExtent + ExtentWidth) = *(uint*)(caps + CapsMinImageExtent + ExtentWidth) =
                *(uint*)(caps + CapsMaxImageExtent + ExtentWidth) = width;
            *(uint*)(caps + CapsCurrentExtent + ExtentHeight) = *(uint*)(caps + CapsMinImageExtent + ExtentHeight) =
                *(uint*)(caps + CapsMaxImageExtent + ExtentHeight) = height;
        }

        private static BrovVulkUpscale PlanUpscale(IntPtr device, uint family, byte* info, byte* caps)
        {
            uint width = *(uint*)(info + SwapImageExtent + ExtentWidth);
            uint height = *(uint*)(info + SwapImageExtent + ExtentHeight);
            uint outputWidth = *(uint*)(caps + CapsCurrentExtent + ExtentWidth);
            uint outputHeight = *(uint*)(caps + CapsCurrentExtent + ExtentHeight);
            if (width == 0 || height == 0 || outputWidth is 0 or uint.MaxValue || outputHeight is 0 or uint.MaxValue)
                return null;
            if (GuestDisplay.Scaled ? width == outputWidth && height == outputHeight : width >= outputWidth || height >= outputHeight)
                return null;
            *(uint*)(info + SwapImageExtent + ExtentWidth) = outputWidth;
            *(uint*)(info + SwapImageExtent + ExtentHeight) = outputHeight;
            *(uint*)(info + SwapImageUsage) |= UsageColorAttachment;

            // An image of a deferred chain takes no view before its first acquire.
            *(uint*)(info + SwapFlags) &= ~(uint)VK_SWAPCHAIN_CREATE_DEFERRED_MEMORY_ALLOCATION_BIT_KHR;
            return new BrovVulkUpscale(device, family, width, height, outputWidth, outputHeight);
        }

        private static bool CanSample(IntPtr physical, uint format, GenState st)
        {
            const uint Needed = VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT | VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT | VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT;
            BrovVulkUpscale.Info features = new(st, "VkFormatProperties");
            BrovVulkApi.vkGetPhysicalDeviceFormatProperties(physical, (int)format, features.Ptr);
            return (*(uint*)features.Field("optimalTilingFeatures") & Needed) == Needed;
        }

        internal int FinishSwapchain(GenState st, IntPtr device, IntPtr info, IntPtr swapchain, in SwapchainPlan plan, int result)
        {
            BrovVulkUpscale pass = plan.Upscale;
            if (pass == null || result != VK_SUCCESS)
                return result;
            *(uint*)(info + SwapImageExtent + ExtentWidth) = pass.Width;
            *(uint*)(info + SwapImageExtent + ExtentHeight) = pass.Height;
            bool ready = false;
            try
            {
                // The pass draws an opaque picture.
                if (pass.Family == uint.MaxValue || *(uint*)(info + SwapArrayLayers) != 1
                    || (*(uint*)(info + SwapCompositeAlpha) & (CompositePreMultiplied | CompositePostMultiplied)) != 0
                    || (*(uint*)(info + SwapFlags) & (uint)(VK_SWAPCHAIN_CREATE_PROTECTED_BIT_KHR | VK_SWAPCHAIN_CREATE_SPLIT_INSTANCE_BIND_REGIONS_BIT_KHR)) != 0
                    || !st.TryGetDevicePhysical(device, out IntPtr physical) || !CanSample(physical, plan.HostFormat, st)
                    || Math.Max(pass.Width, pass.Height) > VulkanStandIns.Gaps(physical).MaxImageDimension2D)
                {
                    RefuseScale("swapchain");
                    return VK_ERROR_FORMAT_NOT_SUPPORTED;
                }

                result = pass.Create(st, physical, swapchain, info, MemoryBudget.VulkanUpscaleBytes - _imageBytes);
                if (result != VK_SUCCESS)
                {
                    RefuseScale("memory");
                    return result < 0 ? result : VK_ERROR_INITIALIZATION_FAILED;
                }
                foreach (var frame in pass.Frames)
                    _proxies.Add(frame.Image);
                if (Stats)
                    Console.Error.WriteLine($"[upscale] source {pass.Width}x{pass.Height} filter={Filter} sharpened={pass.Sharpened} images={pass.Frames.Length} bytes={pass.Bytes}");
                _imageBytes += pass.Bytes;
                ready = true;
                return VK_SUCCESS;
            }
            finally
            {
                if (!ready)
                {
                    pass.Dispose();
                    BrovVulkApi.vkDestroySwapchainKHR(device, swapchain, IntPtr.Zero);
                }
            }
        }

        private bool _scaleRefused;

        private void RefuseScale(string reason)
        {
            if (_scaleRefused)
                return;
            _scaleRefused = true;
            Brovan.Core.Helpers.Utils.LogError($"[BrovVulk] The picture of this program cannot be enlarged ({reason}).");
            System.Threading.ThreadPool.UnsafeQueueUserWorkItem(static why => Brovan.Core.Helpers.DiagnosticLog.Note(GuestDisplay.RunFact, why), reason, false);
        }

        internal void ReleaseImages(IntPtr info)
        {
            if (!HasProxies || info == IntPtr.Zero)
                return;
            IntPtr chain = *(IntPtr*)(info + MemberOffset["VkReleaseSwapchainImagesInfoKHR.swapchain"]);
            if (!_swapchains.TryGetValue(chain, out SwapchainPlan plan) || plan.Upscale == null)
                return;
            uint count = *(uint*)(info + MemberOffset["VkReleaseSwapchainImagesInfoKHR.imageIndexCount"]);
            uint* indices = *(uint**)(info + MemberOffset["VkReleaseSwapchainImagesInfoKHR.pImageIndices"]);
            for (uint i = 0; i < count; i++)
                plan.Upscale.Release(indices[i], IntPtr.Zero);
        }

        internal void ReplaceImages(IntPtr swapchain, IntPtr images, uint count)
        {
            if (!Spatial || !_swapchains.TryGetValue(swapchain, out SwapchainPlan plan) || plan.Upscale == null)
                return;
            for (uint i = 0; i < count; i++)
                ((IntPtr*)images)[i] = plan.Upscale.Frames[i].Image;
        }

        private void ReleaseUpscale(BrovVulkUpscale pass)
        {
            if (pass == null)
                return;
            _imageBytes -= pass.Bytes;
            pass.Dispose();
        }

        internal void Barrier(IntPtr barrier, bool version2)
        {
            if (_proxies.Count == 0)
                return;
            int image = version2 ? Barrier2Image : BarrierImage;
            if (!_proxies.Contains(*(IntPtr*)(barrier + image)))
                return;
            TranslateLayout(barrier + (version2 ? Barrier2Old : BarrierOld));
            TranslateLayout(barrier + (version2 ? Barrier2New : BarrierNew));
        }

        private static void TranslateLayout(IntPtr layout)
        {
            if (*(int*)layout == VK_IMAGE_LAYOUT_PRESENT_SRC_KHR)
                *(int*)layout = VK_IMAGE_LAYOUT_GENERAL;
        }

        internal static int Present(GenState st, IGuestMemory inst, IntPtr queue, IntPtr info)
        {
            if (st.Wsi._proxies.Count != 0)
            {
                int result = st.Wsi.Submit(st, queue, info);
                if (result != VK_SUCCESS)
                    return result;
            }
            return BrovVulkApi.vkQueuePresentKHR(queue, info);
        }

        // The regions are in pixels of the proxy, and the pass draws the whole image.
        private static void DropPresentRegions(IntPtr info)
        {
            IntPtr* link = (IntPtr*)(info + VkOffsets.NodePNext);
            while (*link != IntPtr.Zero)
            {
                IntPtr* next = (IntPtr*)(*link + VkOffsets.NodePNext);
                if (*(int*)*link == VK_STRUCTURE_TYPE_PRESENT_REGIONS_KHR)
                    *link = *next;
                else
                    link = next;
            }
        }

        private int Submit(GenState st, IntPtr queue, IntPtr info)
        {
            uint count = *(uint*)(info + PresentSwapchainCount);
            IntPtr* chains = *(IntPtr**)(info + PresentSwapchains);
            uint* indices = *(uint**)(info + PresentIndices);
            IntPtr* commands = null;
            IntPtr* signals = null;
            uint used = 0;
            for (uint i = 0; i < count; i++)
            {
                if (!_swapchains.TryGetValue(chains[i], out SwapchainPlan plan) || plan.Upscale == null)
                    continue;
                BrovVulkUpscale pass = plan.Upscale;
                if (!_queues.TryGetValue(queue, out var owner) || owner != (pass.Device, pass.Family)
                    || indices[i] >= pass.Frames.Length || !pass.Frames[indices[i]].Acquired)
                {
                    if (Stats)
                        Console.Error.WriteLine($"[upscale] refused queue={owner} expected=({pass.Device}, {pass.Family}) image={indices[i]}");
                    if (owner.Device == pass.Device && owner.Family != pass.Family)
                        RefuseScale("queue");
                    return VK_ERROR_INITIALIZATION_FAILED;
                }
                if (used == 0)
                {
                    int bytes = BrovVulkGenStruct.CheckedBytes(count, IntPtr.Size);
                    commands = (IntPtr*)st.Alloc(bytes);
                    signals = (IntPtr*)st.Alloc(bytes);
                }
                ref BrovVulkUpscale.Frame frame = ref pass.Frames[indices[i]];
                if (used != 0 && new ReadOnlySpan<IntPtr>(commands, (int)used).Contains(frame.Commands))
                    return VK_ERROR_INITIALIZATION_FAILED;
                commands[used] = frame.Commands;
                signals[used++] = frame.Ready;
            }
            if (used == 0)
                return VK_SUCCESS;

            DropPresentRegions(info);
            uint waits = *(uint*)(info + PresentWaitCount);
            IntPtr stages = IntPtr.Zero;
            if (waits != 0)
            {
                stages = st.Alloc(BrovVulkGenStruct.CheckedBytes(waits, sizeof(uint)));
                new Span<uint>((void*)stages, (int)waits).Fill(VK_PIPELINE_STAGE_ALL_COMMANDS_BIT);
            }
            IntPtr submit = st.Alloc(SubmitSize);
            *(int*)submit = VK_STRUCTURE_TYPE_SUBMIT_INFO;
            *(uint*)(submit + SubmitWaitCount) = waits;
            *(IntPtr*)(submit + SubmitWaits) = *(IntPtr*)(info + PresentWaits);
            *(IntPtr*)(submit + SubmitStages) = stages;
            *(uint*)(submit + SubmitCommandCount) = used;
            *(IntPtr*)(submit + SubmitCommands) = (IntPtr)commands;
            *(uint*)(submit + SubmitSignalCount) = used;
            *(IntPtr*)(submit + SubmitSignals) = (IntPtr)signals;
            int result = st.Retire.SubmitPresentation(st, queue, submit);
            if (result == VK_SUCCESS)
            {
                for (uint i = 0; i < count; i++)
                {
                    if (_swapchains.TryGetValue(chains[i], out SwapchainPlan plan) && plan.Upscale != null)
                        plan.Upscale.Release(indices[i], queue);
                }
                *(uint*)(info + PresentWaitCount) = used;
                *(IntPtr*)(info + PresentWaits) = (IntPtr)signals;
            }
            return result;
        }

        public void NoteSurface(IntPtr physicalDevice, IntPtr surface) => Describe(physicalDevice, surface);

        public void NormalizeCapabilities(IntPtr physicalDevice, IntPtr surface, IntPtr capabilities)
        {
            if (capabilities == IntPtr.Zero)
                return;

            SurfaceState state = Describe(physicalDevice, surface);
            if (state == null)
                return;

            byte* caps = (byte*)capabilities;
            if (Spatial && Stats)
                Console.Error.WriteLine($"[upscale] surface {*(uint*)(caps + CapsCurrentExtent + ExtentWidth)}x{*(uint*)(caps + CapsCurrentExtent + ExtentHeight)}");
            if (!Brovan.Android.AndroidHost.IsActive)
            {
                if (GuestDisplay.Scaled)
                    ShowGuestExtent(caps);
            }
            else if (Filter != UpscaleFilter.Auto && CanScale(state, caps))
                ScaleSurface(caps);
            else
                ScaleCurrentExtent(caps);

            uint supported = *(uint*)(caps + CapsSupportedTransforms);
            uint current = *(uint*)(caps + CapsCurrentTransform);
            if (current == TransformIdentity || (supported & TransformIdentity) == 0)
            {
                state.HiddenTransform = false;
                return;
            }

            // A Win32 surface is never pre-rotated, so a guest copies currentTransform straight into
            // preTransform and still renders unrotated. Report identity and let the compositor rotate.
            *(uint*)(caps + CapsCurrentTransform) = TransformIdentity;
            state.HiddenTransform = true;
        }

        // A guest sizes its swapchain, and every render target it derives from the surface, off
        // currentExtent, so the presentation engine scales a smaller one back up to the window.
        private static void ScaleCurrentExtent(byte* caps)
        {
            float scale = RenderScale;
            if (scale >= 1f || scale <= 0f)
                return;

            uint width = *(uint*)(caps + CapsCurrentExtent + ExtentWidth);
            uint height = *(uint*)(caps + CapsCurrentExtent + ExtentHeight);

            // 0xFFFFFFFF means the surface takes its size from the swapchain, not the other way round.
            if (width == 0 || height == 0 || width == uint.MaxValue || height == uint.MaxValue)
                return;

            *(uint*)(caps + CapsCurrentExtent + ExtentWidth) =
                ScaleAxis(width, scale, *(uint*)(caps + CapsMinImageExtent + ExtentWidth));
            *(uint*)(caps + CapsCurrentExtent + ExtentHeight) =
                ScaleAxis(height, scale, *(uint*)(caps + CapsMinImageExtent + ExtentHeight));
        }

        private static uint ScaleAxis(uint value, float scale, uint minimum)
        {
            uint scaled = (uint)(value * scale);
            if (scaled < minimum)
                scaled = minimum;

            return scaled == 0 ? 1u : scaled;
        }

        public void NormalizeCapabilities2(IntPtr physicalDevice, IntPtr surfaceInfo, IntPtr capabilities2)
        {
            if (surfaceInfo == IntPtr.Zero || capabilities2 == IntPtr.Zero)
                return;

            NormalizeCapabilities(physicalDevice, *(IntPtr*)((byte*)surfaceInfo + SurfaceInfo2Surface), capabilities2 + Caps2Inner);
        }

        public SwapchainPlan ReconcileSwapchain(IntPtr device, IntPtr createInfo, GenState state, IGuestMemory instance)
        {
            if (createInfo == IntPtr.Zero)
                return default;

            byte* info = (byte*)createInfo;
            IntPtr surface = *(IntPtr*)(info + SwapSurface);
            if (surface == IntPtr.Zero)
                return default;

            if (!state.TryGetDevicePhysical(device, out IntPtr physicalDevice))
                return default;
            SurfaceState described = Describe(physicalDevice, surface);
            if (described == null)
                return default;

            SucceedRetiring(state, device, surface, (IntPtr*)(info + SwapOldSwapchain));
            uint guestFormat = *(uint*)(info + SwapImageFormat);

            byte* caps = stackalloc byte[CapsSize];
            new Span<byte>(caps, CapsSize).Clear();
            bool extentDiffers = false;
            BrovVulkUpscale upscale = null;

            // Straight from the host, so these still carry the surface's real extent.
            if (BrovVulkApi.vkGetPhysicalDeviceSurfaceCapabilitiesKHR(described.PhysicalDevice, surface, (IntPtr)caps) >= 0)
            {
                ClampImageCount(info, caps);
                if (GuestDisplay.Scaled)
                    upscale = PlanUpscale(device, PresentFamily(device, physicalDevice, surface), info, caps);
                else if (Brovan.Android.AndroidHost.IsActive && Filter != UpscaleFilter.Auto && CanScale(described, caps))
                    upscale = PlanUpscale(device, described.PresentFamily, info, caps);
                if (upscale == null)
                    ClampImageExtent(info, caps);
                ClampArrayLayers(info, caps);
                ReconcileUsage(info, caps);
                ReconcileCompositeAlpha(info, caps);
                ReconcilePreTransform(info, caps);
                extentDiffers = upscale == null && ExtentsDiffer(info, caps);
            }

            ReconcileFormat(info, described, instance);
            ReconcilePresentMode(info, described);

            return new SwapchainPlan(surface, guestFormat, *(uint*)(info + SwapImageFormat), described.HiddenTransform, extentDiffers, upscale);
        }

        public void NoteSwapchain(IntPtr swapchain, in SwapchainPlan plan)
        {
            if (swapchain == IntPtr.Zero || plan.Surface == IntPtr.Zero)
                return;

            ForgetSwapchain(swapchain);
            _swapchains[swapchain] = plan;
            if (plan.SuboptimalExpected)
                _expectedSuboptimal++;
        }

        public void NoteSwapchainImages(IntPtr swapchain, IntPtr images, uint count)
        {
            if (images == IntPtr.Zero || count == 0
                || !_swapchains.TryGetValue(swapchain, out SwapchainPlan plan) || !plan.Substituted)
                return;

            if (!_swapchainImages.TryGetValue(swapchain, out List<IntPtr> owned))
            {
                owned = new List<IntPtr>((int)count);
                _swapchainImages[swapchain] = owned;
            }

            ImageFormat fix = new ImageFormat(swapchain, plan.GuestFormat, plan.HostFormat);
            for (uint k = 0; k < count; k++)
            {
                IntPtr image = *(IntPtr*)((byte*)images + k * 8);
                if (image == IntPtr.Zero)
                    continue;
                if (!_imageFormats.TryGetValue(image, out ImageFormat held) || held.Swapchain != swapchain)
                    owned.Add(image);
                _imageFormats[image] = fix;
            }
        }

        // The swapchain images carry the format the surface could allocate, not the one the guest named,
        // and the view is what decides how that memory is read and written.
        public void ReconcileImageView(IntPtr createInfo)
        {
            if (createInfo == IntPtr.Zero || _imageFormats.Count == 0)
                return;

            byte* info = (byte*)createInfo;
            IntPtr image = *(IntPtr*)(info + ViewImage);
            if (image == IntPtr.Zero || !_imageFormats.TryGetValue(image, out ImageFormat fix))
                return;

            if (*(uint*)(info + ViewFormat) == fix.GuestFormat)
                *(uint*)(info + ViewFormat) = fix.HostFormat;
        }

        // An attachment that begins or ends in PRESENT_SRC is a swapchain image, so its format has to be
        // one the surface offers even when the render pass is built before any swapchain exists.
        public void ReconcileRenderPass(IntPtr createInfo, bool version2)
        {
            if (createInfo == IntPtr.Zero || _surfaces.Count == 0)
                return;

            byte* info = (byte*)createInfo;
            uint count = *(uint*)(info + (version2 ? Pass2AttachmentCount : PassAttachmentCount));
            byte* attachments = (byte*)*(IntPtr*)(info + (version2 ? Pass2Attachments : PassAttachments));
            if (count == 0 || attachments == null)
                return;

            int stride = version2 ? Attachment2Size : AttachmentSize;
            int formatOffset = version2 ? Attachment2Format : AttachmentFormat;
            int initialOffset = version2 ? Attachment2InitialLayout : AttachmentInitialLayout;
            int finalOffset = version2 ? Attachment2FinalLayout : AttachmentFinalLayout;

            for (uint k = 0; k < count; k++)
            {
                byte* attachment = attachments + k * (uint)stride;
                if (*(uint*)(attachment + initialOffset) != LayoutPresentSrc && *(uint*)(attachment + finalOffset) != LayoutPresentSrc)
                    continue;

                if (TryResolvePresentableFormat(*(uint*)(attachment + formatOffset), out uint host))
                    *(uint*)(attachment + formatOffset) = host;
            }
        }

        // Reporting identity for a rotated surface, or a smaller extent for a scaled one, leaves the
        // swapchain permanently disagreeing with it, so a guest that rebuilds on VK_SUBOPTIMAL_KHR would
        // never stop. A real geometry change still reaches the guest as VK_ERROR_OUT_OF_DATE_KHR.
        public int FilterAcquireResult(int result, IntPtr swapchain, uint index)
        {
            if (Spatial && (result == 0 || result == Suboptimal) && _swapchains.TryGetValue(swapchain, out SwapchainPlan acquired))
                acquired.Upscale?.Acquire(index);
            if (result != Suboptimal || _expectedSuboptimal == 0)
                return result;

            return _swapchains.TryGetValue(swapchain, out SwapchainPlan plan) && plan.SuboptimalExpected ? 0 : result;
        }

        public int FilterAcquireResult2(int result, IntPtr acquireInfo, uint index)
            => acquireInfo == IntPtr.Zero ? result : FilterAcquireResult(result, *(IntPtr*)((byte*)acquireInfo + AcquireSwapchain), index);

        public IntPtr SurfaceOf(IntPtr swapchain) => _swapchains.TryGetValue(swapchain, out SwapchainPlan plan) ? plan.Surface : IntPtr.Zero;

        public int FilterPresentResult(int result, IntPtr presentInfo)
        {
            if (result != Suboptimal || _expectedSuboptimal == 0 || presentInfo == IntPtr.Zero)
                return result;

            byte* info = (byte*)presentInfo;
            uint count = *(uint*)(info + PresentSwapchainCount);
            byte* swapchains = (byte*)*(IntPtr*)(info + PresentSwapchains);
            if (count == 0 || swapchains == null)
                return result;

            for (uint k = 0; k < count; k++)
            {
                IntPtr swapchain = *(IntPtr*)(swapchains + k * 8);
                if (!_swapchains.TryGetValue(swapchain, out SwapchainPlan plan) || !plan.SuboptimalExpected)
                    return result;
            }

            return 0;
        }

        public void Forget(IntPtr handle, string type)
        {
            if (type == "VkSwapchainKHR")
                ForgetSwapchain(handle);
            else if (type == "VkSurfaceKHR")
                _surfaces.Remove(handle);
        }

        private void ForgetSwapchain(IntPtr swapchain)
        {
            if (_swapchains.TryGetValue(swapchain, out SwapchainPlan plan))
            {
                if (plan.SuboptimalExpected)
                    _expectedSuboptimal--;
                if (plan.Upscale != null)
                    foreach (var frame in plan.Upscale.Frames)
                        _proxies.Remove(frame.Image);
                _swapchains.Remove(swapchain);
            }

            if (!_swapchainImages.TryGetValue(swapchain, out List<IntPtr> owned))
                return;

            // A recreated swapchain can be handed the same images before the old one is destroyed, so
            // only the entries this swapchain still owns may go.
            for (int k = 0; k < owned.Count; k++)
                if (_imageFormats.TryGetValue(owned[k], out ImageFormat fix) && fix.Swapchain == swapchain)
                    _imageFormats.Remove(owned[k]);

            _swapchainImages.Remove(swapchain);
        }

        private SurfaceState Describe(IntPtr physicalDevice, IntPtr surface)
        {
            if (surface == IntPtr.Zero || physicalDevice == IntPtr.Zero)
                return null;

            if (_surfaces.TryGetValue(surface, out SurfaceState state) && state.PhysicalDevice == physicalDevice)
                return state;

            state ??= new SurfaceState();
            state.PhysicalDevice = physicalDevice;
            if (Spatial && Brovan.Android.AndroidHost.IsActive)
                state.PresentFamily = FindPresentFamily(physicalDevice, surface);
            state.Formats = QueryFormats(physicalDevice, surface);
            state.PresentModes = QueryPresentModes(physicalDevice, surface);
            _surfaces[surface] = state;
            return state;
        }

        private static uint[] QueryFormats(IntPtr physicalDevice, IntPtr surface)
        {
            uint count = MaxSurfaceFormats;
            byte* buffer = stackalloc byte[MaxSurfaceFormats * SurfaceFormatSize];
            if (BrovVulkApi.vkGetPhysicalDeviceSurfaceFormatsKHR(physicalDevice, surface, (IntPtr)(&count), (IntPtr)buffer) < 0)
                return Array.Empty<uint>();

            if (count > MaxSurfaceFormats)
                count = MaxSurfaceFormats;
            if (count == 0)
                return Array.Empty<uint>();

            uint[] pairs = new uint[count * 2];
            for (uint k = 0; k < count; k++)
            {
                byte* entry = buffer + k * (uint)SurfaceFormatSize;
                pairs[k * 2] = *(uint*)(entry + SurfaceFormatFormat);
                pairs[k * 2 + 1] = *(uint*)(entry + SurfaceFormatColorSpace);
            }
            return pairs;
        }

        private static uint[] QueryPresentModes(IntPtr physicalDevice, IntPtr surface)
        {
            uint count = MaxPresentModes;
            uint* buffer = stackalloc uint[MaxPresentModes];
            if (BrovVulkApi.vkGetPhysicalDeviceSurfacePresentModesKHR(physicalDevice, surface, (IntPtr)(&count), (IntPtr)buffer) < 0)
                return Array.Empty<uint>();

            if (count > MaxPresentModes)
                count = MaxPresentModes;
            if (count == 0)
                return Array.Empty<uint>();

            uint[] modes = new uint[count];
            for (uint k = 0; k < count; k++)
                modes[k] = buffer[k];
            return modes;
        }

        private static void ClampImageCount(byte* info, byte* caps)
        {
            uint want = *(uint*)(info + SwapMinImageCount);
            uint min = *(uint*)(caps + CapsMinImageCount);
            uint max = *(uint*)(caps + CapsMaxImageCount);
            uint use = want < min ? min : want;
            if (max != 0 && use > max)
                use = max;
            if (use != want)
                *(uint*)(info + SwapMinImageCount) = use;
        }

        private static void ClampImageExtent(byte* info, byte* caps)
        {
            uint maxWidth = *(uint*)(caps + CapsMaxImageExtent + ExtentWidth);
            uint maxHeight = *(uint*)(caps + CapsMaxImageExtent + ExtentHeight);
            if (maxWidth == 0 || maxHeight == 0)
                return;

            uint width = *(uint*)(info + SwapImageExtent + ExtentWidth);
            uint height = *(uint*)(info + SwapImageExtent + ExtentHeight);
            // An empty extent means the surface has no area, which the host has to reject as it would
            // natively. Growing it to the minimum would hide that behind a swapchain nobody can see.
            if (width == 0 || height == 0)
                return;

            uint minWidth = *(uint*)(caps + CapsMinImageExtent + ExtentWidth);
            uint minHeight = *(uint*)(caps + CapsMinImageExtent + ExtentHeight);

            uint useWidth = width < minWidth ? minWidth : width > maxWidth ? maxWidth : width;
            uint useHeight = height < minHeight ? minHeight : height > maxHeight ? maxHeight : height;

            if (useWidth != width)
                *(uint*)(info + SwapImageExtent + ExtentWidth) = useWidth;
            if (useHeight != height)
                *(uint*)(info + SwapImageExtent + ExtentHeight) = useHeight;
        }

        private static bool ExtentsDiffer(byte* info, byte* caps)
        {
            uint surfaceWidth = *(uint*)(caps + CapsCurrentExtent + ExtentWidth);
            uint surfaceHeight = *(uint*)(caps + CapsCurrentExtent + ExtentHeight);
            if (surfaceWidth == uint.MaxValue || surfaceHeight == uint.MaxValue)
                return false;

            return *(uint*)(info + SwapImageExtent + ExtentWidth) != surfaceWidth
                || *(uint*)(info + SwapImageExtent + ExtentHeight) != surfaceHeight;
        }

        private static void ClampArrayLayers(byte* info, byte* caps)
        {
            uint want = *(uint*)(info + SwapArrayLayers);
            uint max = *(uint*)(caps + CapsMaxArrayLayers);
            uint use = want == 0 ? 1u : want;
            if (max != 0 && use > max)
                use = max;
            if (use != want)
                *(uint*)(info + SwapArrayLayers) = use;
        }

        private static void ReconcileUsage(byte* info, byte* caps)
        {
            uint want = *(uint*)(info + SwapImageUsage);
            uint supported = *(uint*)(caps + CapsSupportedUsage);
            if (supported == 0 || (want & ~supported) == 0)
                return;

            uint use = want & supported;
            if (use == 0)
                use = supported & UsageColorAttachment;
            if (use != 0)
                *(uint*)(info + SwapImageUsage) = use;
        }

        private static void ReconcileCompositeAlpha(byte* info, byte* caps)
        {
            uint want = *(uint*)(info + SwapCompositeAlpha);
            uint supported = *(uint*)(caps + CapsSupportedAlpha);
            if (supported == 0 || IsSupportedBit(want, supported))
                return;

            *(uint*)(info + SwapCompositeAlpha) = Prefer(supported, CompositeInherit, CompositeOpaque, CompositePreMultiplied, CompositePostMultiplied);
        }

        private static void ReconcilePreTransform(byte* info, byte* caps)
        {
            uint want = *(uint*)(info + SwapPreTransform);
            uint supported = *(uint*)(caps + CapsSupportedTransforms);
            if (supported == 0 || IsSupportedBit(want, supported))
                return;

            uint current = *(uint*)(caps + CapsCurrentTransform);
            *(uint*)(info + SwapPreTransform) = (supported & TransformIdentity) != 0 ? TransformIdentity
                : IsSupportedBit(current, supported) ? current
                : LowestBit(supported);
        }

        private static void ReconcilePresentMode(byte* info, SurfaceState state)
        {
            uint[] modes = state.PresentModes;
            if (modes.Length == 0)
                return;

            uint want = *(uint*)(info + SwapPresentMode);
            for (int k = 0; k < modes.Length; k++)
                if (modes[k] == want)
                    return;

            uint use = PreferMode(modes, PresentModeFifo, PresentModeFifoRelaxed, PresentModeMailbox, PresentModeImmediate);
            *(uint*)(info + SwapPresentMode) = use == uint.MaxValue ? modes[0] : use;
        }

        private static void ReconcileFormat(byte* info, SurfaceState state, IGuestMemory instance)
        {
            uint[] offered = state.Formats;
            if (offered.Length == 0)
                return;

            uint wantFormat = *(uint*)(info + SwapImageFormat);
            uint wantSpace = *(uint*)(info + SwapColorSpace);

            for (int k = 0; k < offered.Length; k += 2)
                if (offered[k] == wantFormat && offered[k + 1] == wantSpace)
                    return;

            PickPair(offered, wantFormat, wantSpace, out uint useFormat, out uint useSpace);
            *(uint*)(info + SwapImageFormat) = useFormat;
            *(uint*)(info + SwapColorSpace) = useSpace;
            RewriteViewFormatList(info, wantFormat, useFormat);

            if (instance != null && (instance.GuestLogFlags & LogFlags.Issues) != 0)
                instance.TriggerEventMessage($"[BrovVulk] surface does not offer swapchain format {wantFormat}/{wantSpace}; using {useFormat}/{useSpace}.", LogFlags.Issues);
        }

        private static void RewriteViewFormatList(byte* info, uint guestFormat, uint hostFormat)
        {
            for (byte* node = (byte*)*(IntPtr*)(info + SwapPNext); node != null; node = (byte*)*(IntPtr*)(node + 8))
            {
                if (*(uint*)node != StructureTypeImageFormatList)
                    continue;

                uint count = *(uint*)(node + FormatListCount);
                uint* formats = (uint*)*(IntPtr*)(node + FormatListFormats);
                if (formats == null)
                    continue;

                for (uint k = 0; k < count; k++)
                    if (formats[k] == guestFormat)
                        formats[k] = hostFormat;
            }
        }

        private bool TryResolvePresentableFormat(uint format, out uint host)
        {
            host = 0;
            bool resolved = false;
            foreach (KeyValuePair<IntPtr, SurfaceState> entry in _surfaces)
            {
                uint[] offered = entry.Value.Formats;
                if (offered.Length == 0)
                    continue;

                for (int k = 0; k < offered.Length; k += 2)
                    if (offered[k] == format)
                        return false;

                PickPair(offered, format, uint.MaxValue, out uint candidate, out _);
                if (resolved && candidate != host)
                    return false;

                host = candidate;
                resolved = true;
            }

            return resolved && host != format;
        }

        private static void PickPair(uint[] offered, uint wantFormat, uint wantSpace, out uint format, out uint space)
        {
            uint sibling = SwapChannelOrder(wantFormat);
            uint alias = ByteIdenticalFormat(wantFormat);
            uint siblingAlias = sibling == 0 ? 0 : ByteIdenticalFormat(sibling);

            if (TryFindPair(offered, wantFormat, wantSpace, out format, out space)
                || TryFindPair(offered, sibling, wantSpace, out format, out space)
                || TryFindPair(offered, alias, wantSpace, out format, out space)
                || TryFindPair(offered, siblingAlias, wantSpace, out format, out space)
                || TryFindPair(offered, wantFormat, uint.MaxValue, out format, out space)
                || TryFindPair(offered, sibling, uint.MaxValue, out format, out space)
                || TryFindPair(offered, alias, uint.MaxValue, out format, out space)
                || TryFindPair(offered, siblingAlias, uint.MaxValue, out format, out space))
                return;

            // Encoding survives ahead of layout: an sRGB target would gamma-encode output the guest has
            // already encoded, and the colours come out washed.
            bool srgb = IsSrgb(wantFormat);
            for (int k = 0; k < offered.Length; k += 2)
            {
                if (IsSrgb(offered[k]) != srgb)
                    continue;
                format = offered[k];
                space = offered[k + 1];
                return;
            }

            format = offered[0];
            space = offered[1];
        }

        private static bool TryFindPair(uint[] offered, uint format, uint space, out uint gotFormat, out uint gotSpace)
        {
            if (format != 0)
            {
                for (int k = 0; k < offered.Length; k += 2)
                {
                    if (offered[k] != format || (space != uint.MaxValue && offered[k + 1] != space))
                        continue;
                    gotFormat = offered[k];
                    gotSpace = offered[k + 1];
                    return true;
                }
            }

            gotFormat = 0;
            gotSpace = 0;
            return false;
        }

        // VkFormat keeps the channel-swapped pairs in fixed runs, so the sibling holds the numeric type
        // and the bit layout and only reverses the channel order. A shader writes the same components to
        // either one, which is what keeps the colours as the guest meant them.
        private static uint SwapChannelOrder(uint format)
        {
            if (format >= 2 && format <= 7) return format ^ 1u;
            if (format >= 23 && format <= 29) return format + 7;
            if (format >= 30 && format <= 36) return format - 7;
            if (format >= 37 && format <= 43) return format + 7;
            if (format >= 44 && format <= 50) return format - 7;
            if (format >= 58 && format <= 63) return format + 6;
            if (format >= 64 && format <= 69) return format - 6;
            return 0;
        }

        // A8B8G8R8_*_PACK32 holds the same bytes as R8G8B8A8_* on a little-endian host.
        private static uint ByteIdenticalFormat(uint format)
        {
            if (format >= 37 && format <= 43) return format + 14;
            if (format >= 51 && format <= 57) return format - 14;
            return 0;
        }

        private static bool IsSrgb(uint format) =>
            format == 15 || format == 22 || format == 29 || format == 36 || format == 43 || format == 50 || format == 57;

        private static bool IsSupportedBit(uint value, uint supported) =>
            value != 0 && (value & (value - 1)) == 0 && (value & supported) != 0;

        private static uint LowestBit(uint value) => value & (uint)(-(int)value);

        private static uint Prefer(uint supported, uint first, uint second, uint third, uint fourth)
        {
            if ((supported & first) != 0) return first;
            if ((supported & second) != 0) return second;
            if ((supported & third) != 0) return third;
            if ((supported & fourth) != 0) return fourth;
            return LowestBit(supported);
        }

        private static uint PreferMode(uint[] modes, uint first, uint second, uint third, uint fourth)
        {
            for (int k = 0; k < modes.Length; k++)
                if (modes[k] == first) return first;
            for (int k = 0; k < modes.Length; k++)
                if (modes[k] == second) return second;
            for (int k = 0; k < modes.Length; k++)
                if (modes[k] == third) return third;
            for (int k = 0; k < modes.Length; k++)
                if (modes[k] == fourth) return fourth;
            return uint.MaxValue;
        }
    }
}
