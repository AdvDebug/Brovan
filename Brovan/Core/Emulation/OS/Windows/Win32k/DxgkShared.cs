using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // A host handle or fd that BrovVulk exported, and the record of what it exported.
    internal sealed class DxgkHostShare
    {
        internal readonly SafeHandle Host;
        internal readonly object Source;

        private DxgkHostShare(SafeHandle Host, object Source)
        {
            this.Host = Host;
            this.Source = Source;
        }

        // Takes ownership of Host, and disposes it on failure.
        internal static bool TryCreate(DxgkProcess Process, SafeHandle Host, object Source, out DxgkHostShare Share)
        {
            Share = new DxgkHostShare(Host, Source);
            if (Process.TryAddHostGpuShare(Share))
                return true;

            Host.Dispose();
            Share = null;
            return false;
        }

        internal void Close(DxgkProcess Process)
        {
            Host.Dispose();
            Process.RemoveHostGpuShare(this);
        }
    }

    internal sealed class DxgkStorage
    {
        internal readonly IntPtr Memory;
        internal readonly ulong Size;
        internal uint Width;
        internal uint Height;
        internal uint Pitch;
        internal uint Format;
        private int References = 1;

        // Takes the place of CPU backing.
        internal readonly DxgkHostShare HostShare;

        private DxgkStorage(IntPtr Memory, ulong Size)
        {
            this.Memory = Memory;
            this.Size = Size;
        }

        internal DxgkStorage(DxgkHostShare HostShare)
        {
            this.HostShare = HostShare;
        }

        internal bool HasHostMemory => HostShare == null;

        internal static bool TryCreate(BinaryEmulator Instance, DxgkProcess Process, ulong Size, out DxgkStorage Storage)
        {
            Storage = null;
            if (Size > Win32kDxgk.SharedSegmentSize - Process.AllocatedBytes)
                return false;

            IntPtr Memory = Instance._emulator.AllocateSharedStorage(Size);
            if (Memory == IntPtr.Zero)
                return false;

            Process.AllocatedBytes += Size;
            Storage = new DxgkStorage(Memory, Size);
            return true;
        }

        internal void AddReference() => References++;

        internal static void AddReferences(DxgkStorage[] Blocks)
        {
            foreach (DxgkStorage Block in Blocks)
                Block.AddReference();
        }

        internal static void Release(BinaryEmulator Instance, DxgkProcess Process, DxgkStorage[] Blocks)
        {
            foreach (DxgkStorage Block in Blocks)
                Block.Release(Instance, Process);
        }

        internal void Release(BinaryEmulator Instance, DxgkProcess Process)
        {
            if (--References != 0)
                return;

            if (HostShare != null)
            {
                HostShare.Close(Process);
                return;
            }

            Instance._emulator.ReleaseSharedStorage(Memory);
            Process.AllocatedBytes -= Size;
        }

        // NT: WarpGetPixelBits gives 32 bits for these formats.
        private static bool HasFourBytePixels(uint Format) => Format is >= 23 and <= 47 or 67 or >= 87 and <= 93;

        // NT: WARPKMALLOCATION::Blt copies raw rows between allocations of one pixel size, at an offset, within each sub-rect.
        internal static void WarpBlt(DxgkStorage Source, DxgkStorage Target, in DxgkDirtyRect SourceRect, DxgkDirtyRect[] SubRects, long OffsetX, long OffsetY,
            in DxgkDirtyRect Clip)
        {
            if (!HasFourBytePixels(Source.Format) || !HasFourBytePixels(Target.Format)
                || !DxgkComposition.HasRows(Source) || !DxgkComposition.HasRows(Target))
                return;

            DxgkDirtyRect Bounds = DxgkComposition.ClampRect(Source, SourceRect);
            DxgkDirtyRect TargetClip = DxgkComposition.ClampRect(Target, Clip);
            if (SubRects.Length == 0)
            {
                CopyOffset(Source, Target, Bounds, OffsetX, OffsetY, TargetClip);
                return;
            }

            foreach (DxgkDirtyRect SubRect in SubRects)
            {
                DxgkDirtyRect Part = DxgkComposition.ClampRect(Source, SubRect);
                CopyOffset(Source, Target, new DxgkDirtyRect(Math.Max(Part.Left, Bounds.Left), Math.Max(Part.Top, Bounds.Top),
                    Math.Min(Part.Right, Bounds.Right), Math.Min(Part.Bottom, Bounds.Bottom)), OffsetX, OffsetY, TargetClip);
            }
        }

        // The rectangle is clamped to the source, and the clip to the target.
        private static unsafe void CopyOffset(DxgkStorage Source, DxgkStorage Target, in DxgkDirtyRect Rect, long OffsetX, long OffsetY,
            in DxgkDirtyRect Clip)
        {
            long Left = Math.Max(Rect.Left + OffsetX, Clip.Left);
            long Right = Math.Min(Rect.Right + OffsetX, Clip.Right);
            long Top = Math.Max(Rect.Top + OffsetY, Clip.Top);
            long Bottom = Math.Min(Rect.Bottom + OffsetY, Clip.Bottom);
            if (Left >= Right || Top >= Bottom)
                return;

            long Bytes = (Right - Left) * 4;
            byte* From = (byte*)Source.Memory;
            byte* Into = (byte*)Target.Memory;
            for (long Row = Top; Row < Bottom; Row++)
                Buffer.MemoryCopy(From + (Row - OffsetY) * Source.Pitch + (Left - OffsetX) * 4, Into + Row * Target.Pitch + Left * 4, Bytes, Bytes);
        }

    }

    // NT: an object ShareObjects returns keeps what it names until its last handle closes.
    internal sealed class DxgkSharedResource : DxgkNtObject, IDxgkNamed
    {
        // D3DDDI_OPENALLOCATIONINFO2
        private const int OpenAllocationInfo2Size64 = 80;
        private const int OpenAllocationInfo2Size32 = 48;

        internal DxgkStorage[] Storage;

        internal DxgkAdapter Adapter;
        internal byte[] RuntimeData = [];
        internal byte[][] AllocationDriverData = [];
        private ulong OpenDataBytes;
        internal bool NtSecuritySharing;

        public DxgkGlobalShare GlobalName { get; set; }

        public override HandleType ObjectType => HandleType.DxgkSharedResourceHandle;

        internal override string TypeName => "DxgkSharedResource";

        // NT charges the copies to the process quota. Here they count against the shared segment.
        internal static bool TryCreate(BinaryEmulator Instance, DxgkProcess Process, DxgkAdapter Adapter, DxgkStorage[] Storage, byte[] RuntimeData,
            byte[][] DriverData, bool Named, out DxgkSharedResource Resource)
        {
            Resource = null;
            ulong Bytes = (ulong)RuntimeData.Length;
            foreach (byte[] Data in DriverData)
                Bytes += (ulong)Data.Length;

            if (Bytes > Win32kDxgk.SharedSegmentSize - Process.AllocatedBytes)
                return false;

            DxgkSharedResource Created = new()
            {
                Adapter = Adapter,
                Storage = Storage,
                RuntimeData = RuntimeData,
                AllocationDriverData = DriverData,
                OpenDataBytes = Bytes,
            };
            Process.AllocatedBytes += Bytes;
            DxgkStorage.AddReferences(Storage);
            Created.InsertHeld(Instance);

            if (Named && !DxgkGlobalShare.TryName(Process, Created))
            {
                Created.Unreference(Instance);
                return false;
            }

            Resource = Created;
            return true;
        }

        // The share belongs to the display adapter.
        internal static bool TryCreateGpuShare(BinaryEmulator Instance, DxgkProcess Process, DxgkHostShare Share, out DxgkSharedResource Resource)
        {
            DxgkStorage Storage = new DxgkStorage(Share);
            bool Created = TryCreate(Instance, Process, Win32kDxgk.Display, [Storage], [], [[]], true, out Resource);
            Storage.Release(Instance, Process);
            return Created;
        }

        internal bool IsGpuShare => GpuShare != null;

        internal DxgkHostShare GpuShare => Storage.Length != 0 ? Storage[0].HostShare : null;

        // NT: dxgkrnl's generic mapping for DxgkSharedResource.
        private const uint MappedRead = 0x20000;
        private const uint MappedWrite = 0x20001;
        private const uint MappedAll = 0xF0001;

        internal static AccessMask MapAccess(uint Desired) =>
            (AccessMask)NtAccessCheck.ApplyGenericMapping(Desired, MappedRead, MappedWrite, MappedRead, MappedAll);

        // Runtime data updates count against the shared segment quota.
        internal bool TryReplaceRuntimeData(DxgkProcess Process, byte[] Data)
        {
            ulong Old = (ulong)RuntimeData.Length;
            ulong New = (ulong)Data.Length;
            if (New > Old && New - Old > Win32kDxgk.SharedSegmentSize - Process.AllocatedBytes)
                return false;

            Process.AllocatedBytes = Process.AllocatedBytes - Old + New;
            OpenDataBytes = OpenDataBytes - Old + New;
            RuntimeData = Data;
            return true;
        }

        // NT: a resource of another adapter fails as an unknown handle.
        private bool IsOpenableBy(DxgkDevice Device) => IsGpuShare ? Adapter == Device.OpenedThrough : Adapter == Device.Adapter;

        // Runtime, total driver and resource driver data sizes and allocation count (DXGDEVICE::QueryResourceInfo).
        internal NTSTATUS QuerySizes(DxgkDevice Device, Span<byte> Sizes)
        {
            if (!IsOpenableBy(Device))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ulong DriverDataBytes = AllocationDriverDataBytes;
            if (DriverDataBytes > uint.MaxValue)
                return NTSTATUS.STATUS_INTEGER_OVERFLOW;

            BinaryPrimitives.WriteUInt32LittleEndian(Sizes, (uint)RuntimeData.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(Sizes.Slice(4), (uint)DriverDataBytes);
            BinaryPrimitives.WriteUInt32LittleEndian(Sizes.Slice(8), 0);
            BinaryPrimitives.WriteUInt32LittleEndian(Sizes.Slice(12), (uint)Storage.Length);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // The checks follow DXGDEVICE::OpenResource.
        internal NTSTATUS Open(BinaryEmulator Instance, DxgkProcess Process, DxgkDevice Device, in DxgkOpenRequest Request, out DxgkResource Opened)
        {
            Opened = null;
            if (!IsOpenableBy(Device) || Request.Count != (uint)Storage.Length || Request.RuntimeSize != (uint)RuntimeData.Length
                || Request.ResourceDriverSize != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (AllocationDriverDataBytes > Request.TotalSize)
                return NTSTATUS.STATUS_NO_MEMORY;

            if (!TryOpen(Instance, Process, Device, out Opened))
                return NTSTATUS.STATUS_NO_MEMORY;

            if (WriteOpenOutputs(Instance, Opened, Request))
                return NTSTATUS.STATUS_SUCCESS;

            Process.Destroy(Instance, Opened);
            Opened = null;
            return NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        internal ulong AllocationDriverDataBytes
        {
            get
            {
                ulong Bytes = 0;
                foreach (byte[] Data in AllocationDriverData)
                    Bytes += (ulong)Data.Length;
                return Bytes;
            }
        }

        private bool TryOpen(BinaryEmulator Instance, DxgkProcess Process, DxgkDevice Device, out DxgkResource Opened)
        {
            Opened = new() { Device = Device, Shared = true, NtSecuritySharing = NtSecuritySharing };
            if (!Process.TryAdd(Opened, out _))
            {
                Opened = null;
                return false;
            }

            Device.Resources.Add(Opened);
            Hold(Instance, ref Opened.SharedFrom, this);
            foreach (DxgkStorage Block in Storage)
            {
                DxgkAllocation Allocation = new() { Device = Device, Storage = Block, Resource = Opened };
                if (!Process.TryAdd(Allocation, out _))
                {
                    Process.Destroy(Instance, Opened);
                    Opened = null;
                    return false;
                }

                Block.AddReference();
                Device.Allocations.Add(Allocation);
                Opened.Allocations.Add(Allocation);
            }

            return true;
        }

        // NT: the allocations' driver data lies back to back in the total buffer.
        private bool WriteOpenOutputs(BinaryEmulator Instance, DxgkResource Opened, in DxgkOpenRequest Request)
        {
            WinSysHelper Helper = Instance.WinHelper;
            int InfoSize = Helper.PointerSize == 8 ? OpenAllocationInfo2Size64 : OpenAllocationInfo2Size32;
            if (RuntimeData.Length != 0 && !Instance.WriteMemory(Request.RuntimeData, RuntimeData))
                return false;

            ulong DataPtr = Request.TotalDriverData;
            for (int Index = 0; Index < Opened.Allocations.Count; Index++)
            {
                byte[] Data = AllocationDriverData[Index];
                ulong InfoPtr = Request.Infos + (ulong)(Index * InfoSize);
                if ((Data.Length != 0 && !Instance.WriteMemory(DataPtr, Data))
                    || !Helper.WriteUInt32(InfoPtr, Opened.Allocations[Index].Handle)
                    || !Helper.WritePointer(InfoPtr + (ulong)Helper.PointerSize, DataPtr)
                    || !Helper.WriteUInt32(InfoPtr + (ulong)(2 * Helper.PointerSize), (uint)Data.Length))
                    return false;

                DataPtr += (ulong)Data.Length;
            }

            return true;
        }

        protected override void OnRelease(BinaryEmulator Instance)
        {
            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            if (GlobalName != null)
                Process.Destroy(Instance, GlobalName);

            Process.AllocatedBytes -= OpenDataBytes;
            DxgkStorage.Release(Instance, Process, Storage);
        }
    }

    // NT: _DXGSHAREDALLOCOBJECT, what ShareObjects makes of a resource. The mutex and the sync object of a keyed mutex texture go with it.
    internal sealed class DxgkSharedAllocation : DxgkNtObject
    {
        internal readonly DxgkSharedResource Resource;
        internal readonly DxgkKeyedMutex Mutex;
        internal readonly DxgkSharedSyncObject SyncObject;

        internal DxgkSharedAllocation(DxgkSharedResource Resource, DxgkKeyedMutex Mutex, DxgkSharedSyncObject SyncObject)
        {
            this.Resource = Resource;
            this.Mutex = Mutex;
            this.SyncObject = SyncObject;
            Resource.Reference();
            Mutex?.Reference();
            SyncObject?.Reference();
        }

        public override HandleType ObjectType => HandleType.DxgkSharedResourceHandle;

        internal override string TypeName => "DxgkSharedResource";

        // A handle that BrovVulk opened names the resource itself.
        internal static NTSTATUS ReferenceResource(BinaryEmulator Instance, ulong Handle, AccessMask Access, out DxgkSharedResource Resource,
            out DxgkSharedAllocation Shared)
        {
            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(Handle, Access, out DxgkNtObject Object);
            Shared = Object as DxgkSharedAllocation;
            Resource = Shared?.Resource ?? Object as DxgkSharedResource;
            return Status == NTSTATUS.STATUS_SUCCESS && Resource == null ? NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH : Status;
        }

        protected override void OnRelease(BinaryEmulator Instance)
        {
            Resource.Unreference(Instance);
            Mutex?.Unreference(Instance);
            SyncObject?.Unreference(Instance);
        }
    }

    internal readonly record struct DxgkOpenRequest(uint Count, ulong Infos, ulong RuntimeData, uint RuntimeSize, uint ResourceDriverSize, ulong TotalDriverData, uint TotalSize);

    internal interface IDxgkNamed
    {
        DxgkGlobalShare GlobalName { get; set; }
    }

    // A D3DKMT global share handle. It names its object and does not hold it.
    internal sealed class DxgkGlobalShare : DxgkObject
    {
        // NT: a global share handle has 2 in its low six bits, and lookups ignore those bits.
        private const uint GlobalHandleTag = 2;

        // NT uses one system-wide table. Brovan tags each share with its guest session slot.
        private const uint SessionMask = ((1u << DxgkProcess.SpareBits) - 1) << DxgkProcess.SpareShift;

        // Does not compile when the session slots do not fit in the spare bits.
        private const uint SpareSlotValues = (1u << DxgkProcess.SpareBits) - 1 - GuestSession.SlotCount;

        private readonly IDxgkNamed Target;

        private DxgkGlobalShare(IDxgkNamed Target)
        {
            this.Target = Target;
        }

        internal static bool TryName(DxgkProcess Process, IDxgkNamed Target)
        {
            DxgkGlobalShare Name = new(Target);
            if (!Process.TryAdd(Name, out _))
                return false;

            Target.GlobalName = Name;
            return true;
        }

        // A name of another kind of object fails as an unknown handle.
        internal static bool TryFind<T>(DxgkProcess Process, uint Value, out T Target) where T : class, IDxgkNamed
        {
            Target = TryGetLocalHandle(Value, out uint Local) && Process.TryGet(Local, out DxgkGlobalShare Name) ? Name.Target as T : null;
            return Target != null;
        }

        internal uint GlobalHandle => Handle | SessionValue | GlobalHandleTag;

        private static uint SessionValue => (uint)(GuestSession.OwnSlot + 1) << DxgkProcess.SpareShift;

        private static bool TryGetLocalHandle(uint Value, out uint Handle)
        {
            Handle = Value & ~SessionMask;
            return (Value & SessionMask) == SessionValue;
        }

        internal override void Release(BinaryEmulator Instance, DxgkProcess Process) => Target.GlobalName = null;
    }

    // It stands for a fence of the guest or for a semaphore of the host driver. A fence destroyed by its D3DKMT handle ignores
    // later signals, so only a host share needs a release here.
    internal sealed class DxgkSharedSyncObject : DxgkNtObject, IDxgkNamed
    {
        internal DxgkFence Fence;
        internal DxgkHostShare HostShare;
        internal bool NtSecuritySharing;

        public DxgkGlobalShare GlobalName { get; set; }

        public override HandleType ObjectType => HandleType.DxgkSharedSyncObjectHandle;

        internal override string TypeName => "DxgkSharedSyncObject";

        // NT: dxgkrnl's generic mapping for DxgkSharedSyncObject.
        internal static AccessMask MapAccess(uint Desired) => (AccessMask)NtAccessCheck.ApplyGenericMapping(Desired, 0x20001, 0x20002, 0x120000, 0x1F0003);

        internal static bool TryCreateGpuShare(BinaryEmulator Instance, DxgkProcess Process, DxgkHostShare Share, bool NtSharing, out DxgkSharedSyncObject Shared)
        {
            DxgkSharedSyncObject Created = new() { HostShare = Share, NtSecuritySharing = NtSharing };
            Created.InsertHeld(Instance);
            Shared = DxgkGlobalShare.TryName(Process, Created) ? Created : null;
            if (Shared == null)
                Created.Unreference(Instance);
            return Shared != null;
        }

        // NT opens every kind of sync object this way but a monitored fence.
        internal NTSTATUS TryOpen(BinaryEmulator Instance, DxgkProcess Process, out DxgkOpenedSyncObject Opened)
        {
            Opened = null;
            if (Fence != null || IsReleased)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            DxgkOpenedSyncObject Created = new(this);
            if (!Process.TryAdd(Created, out _))
                return NTSTATUS.STATUS_NO_MEMORY;

            Reference();
            Opened = Created;
            return NTSTATUS.STATUS_SUCCESS;
        }

        protected override void OnRelease(BinaryEmulator Instance)
        {
            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            if (GlobalName != null)
                Process.Destroy(Instance, GlobalName);
            HostShare?.Close(Process);
        }
    }

    internal sealed class DxgkOpenedSyncObject(DxgkSharedSyncObject Shared) : DxgkObject
    {
        internal readonly DxgkSharedSyncObject Shared = Shared;

        internal override void Release(BinaryEmulator Instance, DxgkProcess Process) => Shared.Unreference(Instance);
    }
}
