using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class DxgkStorage
    {
        internal readonly IntPtr Memory;
        internal readonly ulong Size;
        internal uint Width;
        internal uint Height;
        internal uint Pitch;
        internal uint Format;
        private int References = 1;

        // The host export handle or fd takes the place of CPU backing.
        internal readonly SafeHandle HostShare;

        private DxgkStorage(IntPtr Memory, ulong Size)
        {
            this.Memory = Memory;
            this.Size = Size;
        }

        private DxgkStorage(SafeHandle HostShare)
        {
            this.HostShare = HostShare;
        }

        internal bool HasHostMemory => HostShare == null;

        // Takes ownership of HostShare, and disposes it on failure.
        internal static bool TryCreateHostShare(DxgkProcess Process, SafeHandle HostShare, out DxgkStorage Storage)
        {
            Storage = new DxgkStorage(HostShare);
            if (!Process.TryAddHostGpuShare(Storage))
            {
                HostShare.Dispose();
                Storage = null;
                return false;
            }

            return true;
        }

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
                HostShare.Dispose();
                Process.RemoveHostGpuShare(this);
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
    internal sealed class DxgkSharedResource : DxgkNtObject
    {
        // D3DDDI_OPENALLOCATIONINFO2
        private const int OpenAllocationInfo2Size64 = 80;
        private const int OpenAllocationInfo2Size32 = 48;

        internal DxgkStorage[] Storage;

        internal DxgkAdapter Adapter;
        internal byte[] RuntimeData = [];
        internal byte[][] AllocationDriverData = [];
        private ulong OpenDataBytes;

        internal DxgkGlobalShare GlobalName;

        public override HandleType ObjectType => HandleType.DxgkSharedResourceHandle;

        internal override string TypeName => "DxgkSharedResource";

        // NT charges the copies to the process quota. Here they count against the shared segment.
        internal static bool TryCreate(BinaryEmulator Instance, DxgkProcess Process, DxgkAdapter Adapter, DxgkStorage[] Storage, byte[] RuntimeData,
            byte[][] DriverData, out DxgkSharedResource Resource)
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

            DxgkGlobalShare Name = new() { Resource = Created };
            if (!Process.TryAdd(Name, out _))
            {
                Created.Unreference(Instance);
                return false;
            }

            Created.GlobalName = Name;
            Resource = Created;
            return true;
        }

        // Takes ownership of HostShare. The share belongs to the display adapter.
        internal static bool TryCreateGpuShare(BinaryEmulator Instance, DxgkProcess Process, SafeHandle HostShare, object Source,
            out DxgkSharedResource Resource)
        {
            Resource = null;
            if (!DxgkStorage.TryCreateHostShare(Process, HostShare, out DxgkStorage Storage))
                return false;

            bool Created = TryCreate(Instance, Process, Win32kDxgk.Display, [Storage], [], [[]], out Resource);
            Storage.Release(Instance, Process);
            if (Created)
            {
                Resource.IsGpuShare = true;
                Resource.HostSource = Source;
            }
            return Created;
        }

        internal bool IsGpuShare { get; private set; }

        internal object HostSource { get; private set; }

        internal static bool TryFindByGlobalHandle(DxgkProcess Process, uint Handle, out DxgkSharedResource Resource)
        {
            Resource = DxgkGlobalShare.TryGetLocalHandle(Handle, out uint Local) && Process.TryGet(Local, out DxgkGlobalShare Name) ? Name.Resource : null;
            return Resource != null;
        }

        internal static DxgkSharedResource ReferenceGpuShare(BinaryEmulator Instance, ulong GuestValue, bool NtHandle)
        {
            DxgkSharedResource Resource = null;
            if (NtHandle)
                Resource = Instance.WinHelper.HandleManager.GetObjectByHandle<DxgkSharedResource>(GuestValue);
            else if (GuestValue <= uint.MaxValue)
                TryFindByGlobalHandle(Instance.WinHelper.DxgkProcess, (uint)GuestValue, out Resource);

            if (Resource is not { IsGpuShare: true, IsReleased: false })
                return null;

            Resource.Reference();
            return Resource;
        }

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
            Opened = new() { Device = Device, Shared = true };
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

    internal readonly record struct DxgkOpenRequest(uint Count, ulong Infos, ulong RuntimeData, uint RuntimeSize, uint ResourceDriverSize, ulong TotalDriverData, uint TotalSize);

    // A D3DKMT global share handle. It names its resource and does not hold it.
    internal sealed class DxgkGlobalShare : DxgkObject
    {
        // NT: a global share handle has 2 in its low six bits, and lookups ignore those bits.
        private const uint GlobalHandleTag = 2;

        // NT uses one system-wide table. Brovan tags each share with its guest session slot.
        private const uint SessionMask = ((1u << DxgkProcess.SpareBits) - 1) << DxgkProcess.SpareShift;

        // Does not compile when the session slots do not fit in the spare bits.
        private const uint SpareSlotValues = (1u << DxgkProcess.SpareBits) - 1 - GuestSession.SlotCount;

        internal DxgkSharedResource Resource;

        internal uint GlobalHandle => Handle | SessionValue | GlobalHandleTag;

        private static uint SessionValue => (uint)(GuestSession.OwnSlot + 1) << DxgkProcess.SpareShift;

        internal static bool TryGetLocalHandle(uint Value, out uint Handle)
        {
            Handle = Value & ~SessionMask;
            return (Value & SessionMask) == SessionValue;
        }

        internal override void Release(BinaryEmulator Instance, DxgkProcess Process) => Resource.GlobalName = null;
    }

    // A fence destroyed by its D3DKMT handle ignores later signals, so nothing needs to be released here.
    internal sealed class DxgkSharedSyncObject : DxgkNtObject
    {
        internal DxgkFence Fence;

        public override HandleType ObjectType => HandleType.DxgkSharedSyncObjectHandle;

        internal override string TypeName => "DxgkSharedSyncObject";

        protected override void OnRelease(BinaryEmulator Instance)
        {
        }
    }
}
