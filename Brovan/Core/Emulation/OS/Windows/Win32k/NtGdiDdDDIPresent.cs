using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIPresent : IWinSyscall
    {
        private const uint FlagPresentCountValid = 0x1000;
        private const uint FlagRedirectedFlip = 0x8000;
        private const uint FlagRedirectedBlt = 0x10000;
        private const uint FlagBlt = 0x1;
        private const uint FlagSrcRectValid = 0x80;
        private const uint BltFlags = FlagBlt | FlagSrcRectValid | FlagPresentCountValid | FlagRedirectedBlt;

        // NT refuses this flag and present regions with a redirected flip (DXGCONTEXT::CopyPresentArgs).
        private const uint FlagRefusedWithRedirectedFlip = 0x400000;

        private const int OffsetFlipToken = 16;

        // D3DKMT_COMPOSITION_PRESENTHISTORYTOKEN: a 64-bit handle slot on both architectures.
        private const int OffsetCompositionToken = 16;
        private const int OffsetFenceValue = 0;
        private const int OffsetSurface = 8;
        private const int OffsetPresentLimitId = 32;
        private const int OffsetTokenPresentCount = 104;

        // D3DKMT_BLTMODEL_PRESENTHISTORYTOKEN: 64-bit fields on both architectures.
        private const int OffsetBltPhysicalSurface = 24;
        private const int OffsetBltEventId = 32;

        private const string BltEventPrefix = "\\DwmDxBltEvent_";

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ArgumentsPtr = Instance.WinHelper.GetArg(0);
            int PointerSize = Instance.WinHelper.PointerSize;
            bool Wide = PointerSize == 8;

            // A 32-bit caller's layout is the one whNtGdiDdDDIPresent converts.
            int OffsetFlags = Wide ? 88 : 72;
            int OffsetBroadcastCount = Wide ? 92 : 76;
            int OffsetToken = Wide ? 360 : 344;
            int OffsetSwapchainIndex = Wide ? 28 : 24;
            int OffsetRegions = Wide ? 0x5A0 : 0x590;
            int OffsetPresentLimitSemaphore = Wide ? 0x160 : 0x150;
            int OffsetOptimizeForComposition = Wide ? 0x5D0 : 0x5AC;

            Span<byte> Arguments = stackalloc byte[0x5A8];
            Arguments = Arguments.Slice(0, OffsetRegions + PointerSize);
            if (ArgumentsPtr == 0 || !Instance.ReadMemory(ArgumentsPtr, Arguments))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            if (!Process.TryGet(BinaryPrimitives.ReadUInt32LittleEndian(Arguments), out DxgkContext Context))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint Flags = BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetFlags));
            if ((Flags & FlagRedirectedBlt) != 0 && BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetBroadcastCount)) == 0)
                return PresentBlt(Instance, Process, Context, Arguments, PointerSize, Flags, Arguments.Slice(OffsetToken));

            if ((Flags & FlagRedirectedFlip) == 0 || (Flags & ~(FlagPresentCountValid | FlagRedirectedFlip | FlagRefusedWithRedirectedFlip)) != 0
                || BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetBroadcastCount)) != 0)
                return Instance.WinUnimplemented;

            if ((Flags & FlagRefusedWithRedirectedFlip) != 0 || WinSysHelper.ReadPointerField(Arguments.Slice(OffsetRegions), 0, (uint)PointerSize) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Span<byte> Token = Arguments.Slice(OffsetToken);
            uint Model = BinaryPrimitives.ReadUInt32LittleEndian(Token);
            if (Model == DxgkComposition.TokenModelComposition)
            {
                if (WinSysHelper.ReadPointerField(Arguments.Slice(OffsetPresentLimitSemaphore), 0, (uint)PointerSize) != 0)
                    return Instance.WinUnimplemented;

                return PresentToken(Instance, Process, Context, BinaryPrimitives.ReadUInt64LittleEndian(Token.Slice(OffsetCompositionToken)));
            }

            if (Model != DxgkComposition.TokenModelRedirectedFlip)
                return Instance.WinUnimplemented;

            Span<byte> Flip = Token.Slice(OffsetFlipToken);
            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(BinaryPrimitives.ReadUInt64LittleEndian(Flip.Slice(OffsetSurface)),
                AccessMask.CompositionSurfaceBind, out DxgkCompositionSurface Surface);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            // NT takes the buffer from the binding, so a source allocation or window that does not match it is not refused.
            DxgkCompositionBuffer Buffer = Surface.GetBoundBuffer(BinaryPrimitives.ReadUInt64LittleEndian(Token.Slice(DxgkComposition.OffsetTokenBindingId)));
            if (Buffer == null)
                return NTSTATUS.STATUS_GRAPHICS_PRESENT_BUFFER_NOT_BOUND;

            if (Buffer.Window == 0)
                return Instance.WinUnimplemented;

            ulong FenceValue = BinaryPrimitives.ReadUInt64LittleEndian(Flip.Slice(OffsetFenceValue));
            int PresentLimitReleases = BinaryPrimitives.ReadUInt64LittleEndian(Flip.Slice(OffsetPresentLimitId)) != 0 ? 1 : 0;

            // NT completes the token as skipped when the bound window is gone.
            if (Instance.WinHelper.GetWindow(Buffer.Window) == null)
            {
                Buffer.Skip(Instance, FenceValue, PresentLimitReleases);
                return NTSTATUS.STATUS_GRAPHICS_PRESENT_INVALID_WINDOW;
            }

            uint Index = BinaryPrimitives.ReadUInt32LittleEndian(Flip.Slice(OffsetSwapchainIndex));
            if (Index < Buffer.Realizations.Length && Buffer.Realizations[Index].Length == 1 && !DxgkComposition.IsPresentableFormat(Buffer.Realizations[Index][0].Format))
            {
                Utils.LogError($"[-] dxgk: a present of DXGI format {Buffer.Realizations[Index][0].Format} cannot be shown.");
                return NTSTATUS.STATUS_NOT_SUPPORTED;
            }

            DxgkPresentPacket Present = new()
            {
                Buffer = Buffer,
                Index = Index,
                FenceValue = FenceValue,
                PresentCount = BinaryPrimitives.ReadUInt32LittleEndian(Flip.Slice(OffsetTokenPresentCount)),
                PresentLimitReleases = PresentLimitReleases,
            };

            if (!Process.Gpu.TryEnqueue(Instance, Context, Present))
                return NTSTATUS.STATUS_NO_MEMORY;

            Instance.WinHelper.WriteByte(ArgumentsPtr + (ulong)OffsetOptimizeForComposition, 1);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT copies the source into the destination with the driver's Blt, then queues the token for DWM.
        private static NTSTATUS PresentBlt(BinaryEmulator Instance, DxgkProcess Process, DxgkContext Context, ReadOnlySpan<byte> Arguments, int PointerSize,
            uint Flags, ReadOnlySpan<byte> Token)
        {
            if ((Flags & ~BltFlags) != 0 || (Flags & FlagBlt) == 0 || BinaryPrimitives.ReadUInt32LittleEndian(Token) != DxgkComposition.TokenModelRedirectedBlt)
                return Instance.WinUnimplemented;

            // NT copies the sub-rects before it checks the window or the allocations (DxgkPresent).
            NTSTATUS Status = TryReadSubRects(Instance, Process, Arguments, PointerSize, out DxgkDirtyRect[] SubRects);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            ulong Hwnd = WinSysHelper.ReadPointerField(Arguments, 1, (uint)PointerSize);
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            DxgkDevice Device = Context.Device;
            int OffsetHandles = 2 * PointerSize + 4;
            DxgkAllocation Source = null;
            DxgkAllocation Destination = null;
            if (Window == null)
                Status = NTSTATUS.STATUS_GRAPHICS_PRESENT_INVALID_WINDOW;
            else if (!Process.TryGet(BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetHandles)), Device, out Source)
                     || !Process.TryGet(BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetHandles + 4)), Device, out Destination)
                     || !Source.Storage.HasHostMemory || !Destination.Storage.HasHostMemory)
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Status != NTSTATUS.STATUS_SUCCESS)
            {
                Process.ReleaseSubRectBytes((ulong)SubRects.Length * DxgkDirtyRect.Size);
                return Status;
            }

            DxgkDirtyRect SourceRect = (Flags & FlagSrcRectValid) != 0
                ? DxgkDirtyRect.Read(Arguments.Slice(2 * PointerSize + 32))
                : new DxgkDirtyRect(0, 0, (int)Source.Storage.Width, (int)Source.Storage.Height);

            // dxgkrnl places the copy at the window's client origin inside its redirection surface.
            WinWindow TopLevel = Win32kHelper.GetTopLevelWindow(Instance, Window) ?? Window;
            Win32kHelper.GetScreenRects(Instance, TopLevel, out GdiClipRect Surroundings, out _);
            Win32kHelper.GetScreenRects(Instance, Window, out _, out GdiClipRect Client);

            // Not verified against NT, which queues the token for DWM. A surface the top level no longer holds is not drawn.
            DxgkRedirectionSurface Surface = TopLevel.RedirectionSurface;
            if (Surface != null && (BinaryPrimitives.ReadUInt64LittleEndian(Token.Slice(OffsetBltPhysicalSurface)) != Surface.GlobalHandle
                                    || Destination.Storage != Surface.Resource.Storage[0]))
                Surface = null;

            DxgkBltPresentPacket Present = new()
            {
                Source = Source.Storage,
                Destination = Destination.Storage,
                SourceRect = SourceRect,
                SubRects = SubRects,
                Surface = Surface,
                Window = Hwnd,
                ClientLeft = ClampExtent((long)Client.Left - Surroundings.Left),
                ClientTop = ClampExtent((long)Client.Top - Surroundings.Top),
                ClientWidth = ClampExtent((long)Client.Right - Client.Left),
                ClientHeight = ClampExtent((long)Client.Bottom - Client.Top),
                Event = GetBltEvent(Instance, Window, Surface?.UpdateId ?? 0, BinaryPrimitives.ReadUInt64LittleEndian(Token.Slice(OffsetBltEventId))),
            };

            Present.Hold();
            if (Process.Gpu.TryEnqueue(Instance, Context, Present))
                return NTSTATUS.STATUS_SUCCESS;

            Present.Release(Instance);
            return NTSTATUS.STATUS_NO_MEMORY;
        }

        // Keeps origin plus extent within an int.
        private static int ClampExtent(long Value) => (int)Math.Clamp(Value, 0, int.MaxValue / 2);

        // NT has no count limit below 4 GB of rects and copies them for each present (DXGPRESENT::CopyPresentArgs).
        private static NTSTATUS TryReadSubRects(BinaryEmulator Instance, DxgkProcess Process, ReadOnlySpan<byte> Arguments, int PointerSize,
            out DxgkDirtyRect[] SubRects)
        {
            SubRects = [];
            int OffsetCount = 2 * PointerSize + 48;
            uint Count = BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetCount));
            ulong RectsPtr = WinSysHelper.ReadPointerField(Arguments.Slice(OffsetCount + PointerSize), 0, (uint)PointerSize);
            if (RectsPtr == 0 || Count == 0)
                return NTSTATUS.STATUS_SUCCESS;

            ulong Bytes = (ulong)Count * DxgkDirtyRect.Size;
            if (Bytes > uint.MaxValue)
                return NTSTATUS.STATUS_INTEGER_OVERFLOW;

            if (!Process.TryReserveSubRectBytes(Bytes))
                return NTSTATUS.STATUS_NO_MEMORY;

            DxgkDirtyRect[] Rects = new DxgkDirtyRect[Count];
            const int ChunkRects = NtReadFile.IoChunkBytes / DxgkDirtyRect.Size;
            for (int Done = 0; Done < Rects.Length;)
            {
                int Step = Math.Min(Rects.Length - Done, ChunkRects);
                Span<byte> Data = Instance.WinHelper.ReadMemorySpan(RectsPtr + (ulong)Done * DxgkDirtyRect.Size, (uint)(Step * DxgkDirtyRect.Size));
                // NT turns a fault in the copy into STATUS_INVALID_PARAMETER.
                if (Data.IsEmpty)
                {
                    Process.ReleaseSubRectBytes(Bytes);
                    return NTSTATUS.STATUS_INVALID_PARAMETER;
                }

                for (int Index = 0; Index < Step; Index++)
                    Rects[Done + Index] = DxgkDirtyRect.Read(Data.Slice(Index * DxgkDirtyRect.Size));

                Done += Step;
            }

            SubRects = Rects;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // dwmapi names the event after its EventId, the window in the low half, so the surface's update id is not one.
        private static WinEvent GetBltEvent(BinaryEmulator Instance, WinWindow Window, ulong UpdateId, ulong EventId)
        {
            if (EventId == UpdateId || (uint)EventId != (uint)Window.Hwnd)
                return null;

            if (Window.BltEvent != null && Window.BltEventId == EventId && Instance.WinHelper.IsNamedObject(Window.BltEvent))
                return Window.BltEvent;

            WinObjectDirectory Directory = Instance.WinHelper.AppContainerDirectory ?? Instance.WinHelper.SessionNamedObjects;
            if (!Instance.WinHelper.TryLookupNameForOpen(Directory.Path + BltEventPrefix + EventId.ToString("x"), WinSysHelper.OBJ_CASE_INSENSITIVE,
                    out WinEvent Event, out _))
            {
                Window.BltEvent = null;
                return null;
            }

            Window.BltEvent = Event;
            Window.BltEventId = EventId;
            return Event;
        }

        private static NTSTATUS PresentToken(BinaryEmulator Instance, DxgkProcess Process, DxgkContext Context, ulong Handle)
        {
            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(Handle, AccessMask.None, out DxgkCompositionToken Token);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Token.Reference();
            if (Process.Gpu.TryEnqueue(Instance, Context, new DxgkTokenPacket { Token = Token }))
                return NTSTATUS.STATUS_SUCCESS;

            Token.Unreference(Instance);
            return NTSTATUS.STATUS_NO_MEMORY;
        }
    }
}
