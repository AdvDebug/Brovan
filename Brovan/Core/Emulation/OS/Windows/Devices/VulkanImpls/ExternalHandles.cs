using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Emulation.OS.Windows
{
    // The opaque handle types have the same bits for memory, semaphores and fences. The guest's NT and KMT types map to
    // OPAQUE_WIN32 on Windows and OPAQUE_FD on Linux and Android.
    internal static class ExternalHandles
    {
        internal const uint OpaqueWin32 = (uint)BrovVulkConstants.VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT;
        internal const uint OpaqueWin32Kmt = (uint)BrovVulkConstants.VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT;
        internal const uint OpaqueFd = (uint)BrovVulkConstants.VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
        internal const uint GuestTypes = OpaqueWin32 | OpaqueWin32Kmt;

        // F_DUPFD_CLOEXEC
        private const int DuplicateDescriptorCloseOnExec = 1030;

        // Android is Linux here.
        internal static bool UsesFd => GeneralHelper.IsLinux;

        internal static uint HostType => UsesFd ? OpaqueFd : OpaqueWin32;

        internal static uint ToHost(uint types) => (types & GuestTypes) == 0 ? types : (types & ~GuestTypes) | HostType;

        // The caller owns the duplicate until the driver takes it.
        internal static SafeFileHandle? DuplicateFd(SafeHandle share)
        {
            int fd = NativeUnixImports.Fcntl((int)share.DangerousGetHandle(), DuplicateDescriptorCloseOnExec, 0);
            return fd < 0 ? null : new SafeFileHandle(fd, ownsHandle: true);
        }
    }

    // What an import has to come from. Vulkan asks for the same device UUID and driver UUID.
    internal readonly struct ExportedFrom
    {
        private readonly byte[]? DeviceUuid;
        private readonly byte[]? DriverUuid;

        internal ExportedFrom(GenState st, IntPtr device)
        {
            DeviceUuid = null;
            DriverUuid = null;
            if (!st.TryGetDevicePhysical(device, out IntPtr physicalDevice))
                return;

            VulkanStandIns.DeviceGaps gaps = VulkanStandIns.Gaps(physicalDevice);
            DeviceUuid = gaps.DeviceUuid;
            DriverUuid = gaps.DriverUuid;
        }

        internal bool IsSame(in ExportedFrom other) => SameUuid(DeviceUuid, other.DeviceUuid) && SameUuid(DriverUuid, other.DriverUuid);

        private static bool SameUuid(byte[]? a, byte[]? b) => a == null ? b == null : b != null && a.AsSpan().SequenceEqual(b);
    }
}
