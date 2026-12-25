using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Emulation.OS.Windows
{
    // Offered on every host, because a guest can call its functions without a look at the properties. A host that cannot export says so
    // there, and both functions fail.
    internal static unsafe class ExternalSemaphoreWin32
    {
        internal const string GuestExtension = "VK_KHR_external_semaphore_win32";
        private const string FdExtension = "VK_KHR_external_semaphore_fd";

        private const int Refused = BrovVulkConstants.VK_ERROR_INVALID_EXTERNAL_HANDLE;
        private const uint GenericAll = 0x10000000;
        private const uint BothFeatures = (uint)(BrovVulkConstants.VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT | BrovVulkConstants.VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT);

        private static readonly int ExportTypes = BrovVulkLayout.MemberOffset["VkExportSemaphoreCreateInfo.handleTypes"];
        private static readonly int QueryType = BrovVulkLayout.MemberOffset["VkPhysicalDeviceExternalSemaphoreInfo.handleType"];
        private static readonly int QuerySize = BrovVulkLayout.StructSize["VkPhysicalDeviceExternalSemaphoreInfo"];
        private static readonly int AnswerSize = BrovVulkLayout.StructSize["VkExternalSemaphoreProperties"];
        private static readonly int AnswerExportFromImported = BrovVulkLayout.MemberOffset["VkExternalSemaphoreProperties.exportFromImportedHandleTypes"];
        private static readonly int AnswerCompatible = BrovVulkLayout.MemberOffset["VkExternalSemaphoreProperties.compatibleHandleTypes"];
        private static readonly int AnswerFeatures = BrovVulkLayout.MemberOffset["VkExternalSemaphoreProperties.externalSemaphoreFeatures"];
        private static readonly int TypeInfoSize = BrovVulkLayout.StructSize["VkSemaphoreTypeCreateInfo"];
        private static readonly int TypeInfoType = BrovVulkLayout.MemberOffset["VkSemaphoreTypeCreateInfo.semaphoreType"];

        private static readonly int GetSemaphore = BrovVulkLayout.MemberOffset["VkSemaphoreGetWin32HandleInfoKHR.semaphore"];
        private static readonly int GetType = BrovVulkLayout.MemberOffset["VkSemaphoreGetWin32HandleInfoKHR.handleType"];
        private static readonly int GetFdSemaphore = BrovVulkLayout.MemberOffset["VkSemaphoreGetFdInfoKHR.semaphore"];
        private static readonly int GetFdType = BrovVulkLayout.MemberOffset["VkSemaphoreGetFdInfoKHR.handleType"];
        private static readonly int GetFdSize = BrovVulkLayout.StructSize["VkSemaphoreGetFdInfoKHR"];

        private static readonly int ImportSemaphore = BrovVulkLayout.MemberOffset["VkImportSemaphoreWin32HandleInfoKHR.semaphore"];
        private static readonly int ImportFlags = BrovVulkLayout.MemberOffset["VkImportSemaphoreWin32HandleInfoKHR.flags"];
        private static readonly int ImportType = BrovVulkLayout.MemberOffset["VkImportSemaphoreWin32HandleInfoKHR.handleType"];
        private static readonly int ImportHandle = BrovVulkLayout.MemberOffset["VkImportSemaphoreWin32HandleInfoKHR.handle"];
        private static readonly int ImportName = BrovVulkLayout.MemberOffset["VkImportSemaphoreWin32HandleInfoKHR.name"];
        private static readonly int ImportFdSemaphore = BrovVulkLayout.MemberOffset["VkImportSemaphoreFdInfoKHR.semaphore"];
        private static readonly int ImportFdFlags = BrovVulkLayout.MemberOffset["VkImportSemaphoreFdInfoKHR.flags"];
        private static readonly int ImportFdType = BrovVulkLayout.MemberOffset["VkImportSemaphoreFdInfoKHR.handleType"];
        private static readonly int ImportFdFd = BrovVulkLayout.MemberOffset["VkImportSemaphoreFdInfoKHR.fd"];
        private static readonly int ImportFdSize = BrovVulkLayout.StructSize["VkImportSemaphoreFdInfoKHR"];

        private static readonly IntPtr FdExtensionName = Marshal.StringToHGlobalAnsi(FdExtension);
        private static readonly IntPtr GetSemaphoreFdName = Marshal.StringToHGlobalAnsi("vkGetSemaphoreFdKHR");
        private static readonly IntPtr ImportSemaphoreFdName = Marshal.StringToHGlobalAnsi("vkImportSemaphoreFdKHR");

        // Zero drops the name, which a host without the extension would refuse.
        internal static IntPtr HostExtensionName(IntPtr guestName, VulkanStandIns.DeviceGaps gaps) =>
            !HasHostExtension(gaps) ? IntPtr.Zero : ExternalHandles.UsesFd ? FdExtensionName : guestName;

        private static bool HasHostExtension(VulkanStandIns.DeviceGaps gaps) => gaps.HostExtensions.ContainsKey(ExternalHandles.UsesFd ? FdExtension : GuestExtension);

        internal static void Probe(IntPtr physicalDevice, VulkanStandIns.DeviceGaps gaps)
        {
            if (!HasHostExtension(gaps))
                return;

            gaps.SharesBinarySemaphores = HostShares(physicalDevice, BrovVulkConstants.VK_SEMAPHORE_TYPE_BINARY);
            gaps.SharesTimelineSemaphores = gaps.TimelineSemaphore && HostShares(physicalDevice, BrovVulkConstants.VK_SEMAPHORE_TYPE_TIMELINE);
        }

        private static bool HostShares(IntPtr physicalDevice, int semaphoreType)
        {
            byte* type = stackalloc byte[TypeInfoSize];
            new Span<byte>(type, TypeInfoSize).Clear();
            *(int*)type = BrovVulkConstants.VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO;
            *(int*)(type + TypeInfoType) = semaphoreType;

            byte* query = stackalloc byte[QuerySize];
            new Span<byte>(query, QuerySize).Clear();
            *(int*)query = BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_SEMAPHORE_INFO;
            if (semaphoreType == BrovVulkConstants.VK_SEMAPHORE_TYPE_TIMELINE)
                *(IntPtr*)(query + VkOffsets.NodePNext) = (IntPtr)type;
            *(uint*)(query + QueryType) = ExternalHandles.HostType;

            byte* answer = stackalloc byte[AnswerSize];
            new Span<byte>(answer, AnswerSize).Clear();
            *(int*)answer = BrovVulkConstants.VK_STRUCTURE_TYPE_EXTERNAL_SEMAPHORE_PROPERTIES;
            BrovVulkApi.vkGetPhysicalDeviceExternalSemaphoreProperties(physicalDevice, (IntPtr)query, (IntPtr)answer);
            return (*(uint*)(answer + AnswerFeatures) & BothFeatures) == BothFeatures;
        }

        // The answer comes from the probe, so the host is not asked again.
        internal static void Properties(IntPtr physicalDevice, IntPtr query, IntPtr answer)
        {
            if (answer == IntPtr.Zero)
                return;

            bool shares = false;
            if (query != IntPtr.Zero && *(uint*)(query + QueryType) is ExternalHandles.OpaqueWin32 or ExternalHandles.OpaqueWin32Kmt)
            {
                VulkanStandIns.DeviceGaps gaps = VulkanStandIns.Gaps(physicalDevice);
                shares = IsTimeline(query) ? gaps.SharesTimelineSemaphores : gaps.SharesBinarySemaphores;
            }

            *(uint*)(answer + AnswerExportFromImported) = shares ? ExternalHandles.GuestTypes : 0;
            *(uint*)(answer + AnswerCompatible) = shares ? ExternalHandles.GuestTypes : 0;
            *(uint*)(answer + AnswerFeatures) = shares ? BothFeatures : 0;
        }

        private static bool IsTimeline(IntPtr info)
        {
            byte* type = GenState.FindNode(info, BrovVulkConstants.VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO);
            return type != null && *(int*)(type + TypeInfoType) == BrovVulkConstants.VK_SEMAPHORE_TYPE_TIMELINE;
        }

        internal static int Create(GenState st, IntPtr device, IntPtr info, out uint exported)
        {
            exported = 0;
            byte* export = info == IntPtr.Zero ? null : GenState.FindNode(info, BrovVulkConstants.VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO);
            if (export == null || *(uint*)(export + ExportTypes) == 0)
                return 0;

            exported = *(uint*)(export + ExportTypes);
            if ((exported & ~ExternalHandles.GuestTypes) != 0 || !st.TryGetDevicePhysical(device, out IntPtr physicalDevice))
                return Refused;

            VulkanStandIns.DeviceGaps gaps = VulkanStandIns.Gaps(physicalDevice);
            if (!(IsTimeline(info) ? gaps.SharesTimelineSemaphores : gaps.SharesBinarySemaphores))
                return Refused;

            *(uint*)(export + ExportTypes) = ExternalHandles.HostType;
            return 0;
        }

        internal static void NoteExport(GenState st, IntPtr device, IntPtr semaphore, uint exported)
        {
            if (exported != 0 && semaphore != IntPtr.Zero)
                st.SetSemaphoreExport(semaphore, new ExportedSemaphore(st, device, exported, st.IsTimeline(semaphore)));
        }

        internal static int GetHandle(GenState st, IGuestMemory inst, IntPtr device, IntPtr info, IntPtr handle)
        {
            IntPtr semaphore = *(IntPtr*)(info + GetSemaphore);
            uint type = *(uint*)(info + GetType);
            uint id = st.IdOf(semaphore, "VkSemaphore");
            ExportedSemaphore? export = id != 0 ? st.SemaphoreExport(semaphore) : null;
            if (export == null || type is not (ExternalHandles.OpaqueWin32 or ExternalHandles.OpaqueWin32Kmt) || (export.HandleTypes & type) == 0)
                return Refused;

            int rr = Share(st, inst, device, semaphore, id, export, out object? hold, out uint globalHandle);
            if (rr < 0)
                return rr;

            ulong guest = type == ExternalHandles.OpaqueWin32Kmt ? globalHandle : inst.OpenGpuShareHandle(hold!, GenericAll);
            if (guest == 0)
                return BrovVulkConstants.VK_ERROR_TOO_MANY_OBJECTS;

            *(IntPtr*)handle = (IntPtr)(long)guest;
            return BrovVulkConstants.VK_SUCCESS;
        }

        internal static int Import(GenState st, IGuestMemory inst, IntPtr device, IntPtr info)
        {
            IntPtr semaphore = *(IntPtr*)(info + ImportSemaphore);
            uint type = *(uint*)(info + ImportType);
            uint id = st.IdOf(semaphore, "VkSemaphore");
            bool timeline = st.IsTimeline(semaphore);

            bool temporary = (*(uint*)(info + ImportFlags) & BrovVulkConstants.VK_SEMAPHORE_IMPORT_TEMPORARY_BIT) != 0;

            // The host driver changes the semaphore under a wait that is still in it.
            if (id == 0 || type is not (ExternalHandles.OpaqueWin32 or ExternalHandles.OpaqueWin32Kmt) || *(IntPtr*)(info + ImportName) != IntPtr.Zero
                || (timeline && *(uint*)(info + ImportFlags) != 0) || st.Parks.IsPinned(semaphore, "VkSemaphore"))
                return Refused;

            object? hold = inst.ReferenceGpuShare(GpuShareKind.Semaphore, *(ulong*)(info + ImportHandle), type == ExternalHandles.OpaqueWin32,
                out SafeHandle? shared, out object? source, out uint globalHandle);
            if (hold == null)
                return Refused;

            int rr = source is ExportedSemaphore made && made.Accepts(st, device, timeline) ? BrovVulkConstants.VK_SUCCESS : Refused;

            // The next wait ends a temporary payload, so the share has to name the one that the semaphore keeps.
            if (rr >= 0 && temporary && st.SemaphoreExport(semaphore) is ExportedSemaphore own)
                rr = Share(st, inst, device, semaphore, id, own, out _, out _);
            if (rr >= 0)
                rr = ImportHost(device, info, shared!);
            if (rr < 0 || temporary)
            {
                inst.ReleaseGpuShare(hold);
                return rr;
            }

            // NT: a semaphore opened from a share keeps the share alive.
            st.KeepGpuShare(id, inst, hold, globalHandle);
            return rr;
        }

        private static int Share(GenState st, IGuestMemory inst, IntPtr device, IntPtr semaphore, uint id, ExportedSemaphore export, out object? hold, out uint globalHandle)
        {
            if (st.TryGetGpuShare(id, out hold, out globalHandle))
                return BrovVulkConstants.VK_SUCCESS;

            int rr = ExportHost(device, semaphore, out SafeFileHandle? host);
            if (rr < 0)
                return rr;

            if (!inst.TryShareGpuObject(GpuShareKind.Semaphore, host!, export, (export.HandleTypes & ExternalHandles.OpaqueWin32) != 0, out globalHandle, out hold))
                return BrovVulkConstants.VK_ERROR_TOO_MANY_OBJECTS;

            st.KeepGpuShare(id, inst, hold, globalHandle);
            return BrovVulkConstants.VK_SUCCESS;
        }

        private static int ExportHost(IntPtr device, IntPtr semaphore, out SafeFileHandle? host)
        {
            host = null;
            int rr;
            if (!ExternalHandles.UsesFd)
            {
                int size = BrovVulkLayout.StructSize["VkSemaphoreGetWin32HandleInfoKHR"];
                byte* info = stackalloc byte[size];
                new Span<byte>(info, size).Clear();
                *(int*)info = BrovVulkConstants.VK_STRUCTURE_TYPE_SEMAPHORE_GET_WIN32_HANDLE_INFO_KHR;
                *(IntPtr*)(info + GetSemaphore) = semaphore;
                *(uint*)(info + GetType) = ExternalHandles.OpaqueWin32;
                IntPtr handle = IntPtr.Zero;
                rr = (int)BrovVulkApi.vkGetSemaphoreWin32HandleKHR(device, (IntPtr)info, (IntPtr)(&handle));
                if (rr >= 0 && handle != IntPtr.Zero)
                    host = new SafeFileHandle(handle, ownsHandle: true);
                return rr >= 0 && host == null ? Refused : rr;
            }

            IntPtr export = BrovVulkApi.vkGetDeviceProcAddr(device, GetSemaphoreFdName);
            if (export == IntPtr.Zero)
                return Refused;

            byte* fdInfo = stackalloc byte[GetFdSize];
            new Span<byte>(fdInfo, GetFdSize).Clear();
            *(int*)fdInfo = BrovVulkConstants.VK_STRUCTURE_TYPE_SEMAPHORE_GET_FD_INFO_KHR;
            *(IntPtr*)(fdInfo + GetFdSemaphore) = semaphore;
            *(uint*)(fdInfo + GetFdType) = ExternalHandles.OpaqueFd;
            int fd = -1;
            rr = ((delegate* unmanaged<IntPtr, IntPtr, int*, int>)export)(device, (IntPtr)fdInfo, &fd);
            if (rr >= 0 && fd >= 0)
                host = new SafeFileHandle(fd, ownsHandle: true);
            return rr >= 0 && host == null ? Refused : rr;
        }

        private static int ImportHost(IntPtr device, IntPtr info, SafeHandle shared)
        {
            bool referenced = false;
            try
            {
                shared.DangerousAddRef(ref referenced);
                if (!ExternalHandles.UsesFd)
                {
                    *(uint*)(info + ImportType) = ExternalHandles.OpaqueWin32;
                    *(IntPtr*)(info + ImportHandle) = shared.DangerousGetHandle();
                    return (int)BrovVulkApi.vkImportSemaphoreWin32HandleKHR(device, info);
                }

                IntPtr import = BrovVulkApi.vkGetDeviceProcAddr(device, ImportSemaphoreFdName);
                using SafeFileHandle? duplicate = import == IntPtr.Zero ? null : ExternalHandles.DuplicateFd(shared);
                if (duplicate == null)
                    return Refused;

                byte* fdInfo = stackalloc byte[ImportFdSize];
                new Span<byte>(fdInfo, ImportFdSize).Clear();
                *(int*)fdInfo = BrovVulkConstants.VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_FD_INFO_KHR;
                *(IntPtr*)(fdInfo + ImportFdSemaphore) = *(IntPtr*)(info + ImportSemaphore);
                *(uint*)(fdInfo + ImportFdFlags) = *(uint*)(info + ImportFlags);
                *(uint*)(fdInfo + ImportFdType) = ExternalHandles.OpaqueFd;
                *(int*)(fdInfo + ImportFdFd) = (int)duplicate.DangerousGetHandle();
                int rr = ((delegate* unmanaged<IntPtr, IntPtr, int>)import)(device, (IntPtr)fdInfo);

                // The driver owns the fd of an import that succeeded.
                if (rr >= 0)
                    duplicate.SetHandleAsInvalid();
                return rr;
            }
            finally
            {
                if (referenced)
                    shared.DangerousRelease();
            }
        }
    }

    internal sealed class ExportedSemaphore
    {
        internal readonly uint HandleTypes;
        private readonly bool Timeline;
        private readonly ExportedFrom From;

        internal ExportedSemaphore(GenState st, IntPtr device, uint handleTypes, bool timeline)
        {
            HandleTypes = handleTypes;
            Timeline = timeline;
            From = new ExportedFrom(st, device);
        }

        internal bool Accepts(GenState st, IntPtr device, bool timeline) => timeline == Timeline && From.IsSame(new ExportedFrom(st, device));
    }
}
