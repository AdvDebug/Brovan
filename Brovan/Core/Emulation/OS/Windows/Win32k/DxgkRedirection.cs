using System.Buffers.Binary;
using System.Collections.Generic;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal struct DxgkBltPresent
    {
        internal ulong Window;
        internal GuiThreadManager.FrameSlot Slot;
        internal long Serial;
        internal WinEvent Event;
    }

    internal sealed class DxgkRedirectionSurface : DxgkNtObject, IDxgkPendingPresents
    {
        // NT: always DXGI_FORMAT_B8G8R8A8_UNORM, whatever the swapchain's format.
        internal const uint Format = 87;

        private const uint BindRenderTargetShaderResource = 0x28;
        private const uint MiscShared = 2;

        // D3D11_TEXTURE2D_DESC
        private const int OffsetDescWidth = 0;
        private const int OffsetDescHeight = 4;
        private const int OffsetDescMipLevels = 8;
        private const int OffsetDescArraySize = 12;
        private const int OffsetDescFormat = 16;
        private const int OffsetDescSampleCount = 20;
        private const int OffsetDescBind = 32;
        private const int OffsetDescMisc = 40;

        // d3d11 also writes the fields of the older runtime data form.
        private const int OffsetLegacyWidth = 8;
        private const int OffsetLegacyHeight = 0xC;
        private const int OffsetLegacyFormat = 0x10;
        private const int OffsetLegacyMipLevels = 0x14;

        internal DxgkSharedResource Resource;
        internal uint Width;
        internal uint Height;
        private bool Ended;
        private readonly List<DxgkBltPresent> Pending = new();

        public override HandleType ObjectType => HandleType.DxgkSharedResourceHandle;

        internal override string TypeName => "DxgkRedirectionSurface";

        internal uint GlobalHandle => Resource.GlobalName?.GlobalHandle ?? 0;

        // NT gives a surface id here.
        internal ulong UpdateId => GlobalHandle;

        public bool HasPending => Pending.Count != 0;

        // The caller owns the one reference of the new surface.
        internal static NTSTATUS TryCreate(BinaryEmulator Instance, DxgkProcess Process, uint Width, uint Height, out DxgkRedirectionSurface Surface)
        {
            Surface = null;
            if (!Win32kHelper.IsBlitExtentValid((int)Width, (int)Height))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint Pitch = Width * 4;
            uint Bytes = Pitch * Height;
            if (!DxgkStorage.TryCreate(Instance, Process, Instance.AlignToPageSize(Bytes), out DxgkStorage Storage))
                return NTSTATUS.STATUS_NO_MEMORY;

            Storage.Width = Width;
            Storage.Height = Height;
            Storage.Pitch = Pitch;
            Storage.Format = Format;

            bool Shared = DxgkSharedResource.TryCreate(Instance, Process, Win32kDxgk.BasicRender, [Storage], WriteRuntimeData(Width, Height),
                [WriteWarpData(Width, Height, Pitch, Bytes)], true, out DxgkSharedResource Resource);
            Storage.Release(Instance, Process);
            if (!Shared)
                return NTSTATUS.STATUS_NO_MEMORY;

            Surface = new DxgkRedirectionSurface { Resource = Resource, Width = Width, Height = Height };
            Surface.InsertHeld(Instance);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static byte[] WriteRuntimeData(uint Width, uint Height)
        {
            byte[] Data = new byte[D3D11SharedResourceLayout.Size];
            Span<byte> Blob = Data;
            BinaryPrimitives.WriteUInt32LittleEndian(Blob, D3D11SharedResourceLayout.Size);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(D3D11SharedResourceLayout.OffsetVersion), D3D11SharedResourceLayout.Version);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(OffsetLegacyWidth), Width);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(OffsetLegacyHeight), Height);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(OffsetLegacyFormat), Format);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(OffsetLegacyMipLevels), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(D3D11SharedResourceLayout.OffsetDimension), D3D11SharedResourceLayout.DimensionTexture2D);

            Span<byte> Desc = Blob.Slice(D3D11SharedResourceLayout.OffsetDescription);
            BinaryPrimitives.WriteUInt32LittleEndian(Desc.Slice(OffsetDescWidth), Width);
            BinaryPrimitives.WriteUInt32LittleEndian(Desc.Slice(OffsetDescHeight), Height);
            BinaryPrimitives.WriteUInt32LittleEndian(Desc.Slice(OffsetDescMipLevels), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(Desc.Slice(OffsetDescArraySize), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(Desc.Slice(OffsetDescFormat), Format);
            BinaryPrimitives.WriteUInt32LittleEndian(Desc.Slice(OffsetDescSampleCount), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(Desc.Slice(OffsetDescBind), BindRenderTargetShaderResource);
            BinaryPrimitives.WriteUInt32LittleEndian(Desc.Slice(OffsetDescMisc), MiscShared);
            return Data;
        }

        private static byte[] WriteWarpData(uint Width, uint Height, uint Pitch, uint Bytes)
        {
            byte[] Data = new byte[WarpAllocationLayout.Size];
            Span<byte> Blob = Data;
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(WarpAllocationLayout.OffsetKind), WarpAllocationLayout.KindTexture2D);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(WarpAllocationLayout.OffsetWidth), Width);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(WarpAllocationLayout.OffsetHeight), Height);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(WarpAllocationLayout.OffsetDepth), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(WarpAllocationLayout.OffsetFormat), Format);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(WarpAllocationLayout.OffsetPitch), Pitch);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(WarpAllocationLayout.OffsetBytes), Bytes);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(WarpAllocationLayout.OffsetArraySize), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(WarpAllocationLayout.OffsetMipLevels), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(WarpAllocationLayout.OffsetBind), BindRenderTargetShaderResource);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(WarpAllocationLayout.OffsetSampleDesc), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.Slice(WarpAllocationLayout.OffsetFlags), WarpAllocationLayout.SurfaceFlags);
            return Data;
        }

        internal bool TryPresent(BinaryEmulator Instance, DxgkBltPresentPacket Present)
        {
            if (Ended)
                return true;

            // The bound is per presenting window, as each window has its own frame slot.
            if (CountPending(Present.Window) >= MemoryBudget.DxgkPendingPresents)
                return false;

            DxgkBltPresent Entry = new() { Window = Present.Window, Event = Present.Event };
            bool Drawn = DxgkComposition.TryHandToWindow(Instance, Present.Window, Resource.Storage, DxgkComposition.ScalingNone, Present.ClientLeft,
                Present.ClientTop, BorrowFor: null, out Entry.Slot, out Entry.Serial);

            if (Pending.Count == 0)
            {
                Reference();
                Instance.WinHelper.DxgkProcess.AddPendingPresents(this);
            }

            Pending.Add(Entry);
            Present.Event = null;
            if (!Drawn)
                RetireConsumed(Instance);

            return true;
        }

        private int CountPending(ulong Window)
        {
            int Count = 0;
            foreach (DxgkBltPresent Entry in Pending)
            {
                if (Entry.Window == Window)
                    Count++;
            }

            return Count;
        }

        // Each present has its own window's slot, so one that is not consumed yet does not hold up the others.
        public void RetireConsumed(BinaryEmulator Instance)
        {
            if (Pending.Count == 0)
                return;

            int Kept = 0;
            for (int Index = 0; Index < Pending.Count; Index++)
            {
                DxgkBltPresent Entry = Pending[Index];
                if (Entry.Slot.HasConsumed(Entry.Serial))
                {
                    Entry.Event?.SetState(true);
                    Entry.Event?.ReleaseKept();
                }
                else
                {
                    Pending[Kept++] = Entry;
                }
            }

            Pending.RemoveRange(Kept, Pending.Count - Kept);
            if (Kept == 0)
                Unreference(Instance);
        }

        protected override void OnRelease(BinaryEmulator Instance)
        {
            Ended = true;
            foreach (DxgkBltPresent Entry in Pending)
                Entry.Event?.ReleaseKept();
            Pending.Clear();
            Instance.WinHelper.DxgkProcess.RemovePendingPresents(this);
            Resource.Unreference(Instance);
        }
    }
}
