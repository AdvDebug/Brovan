using System.Buffers.Binary;
using System.Collections.Generic;
using System.Runtime.Intrinsics;
using System.Text;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class DxgkCompositionSurface : DxgkNtObject
    {
        internal const int StatisticsSize = 0x50;

        // NT DxgkCompositionObjectType is 1 for a surface and 2 for a token.
        internal const uint ObjectKind = 1;

        internal readonly List<DxgkCompositionBuffer> Buffers = new();
        private ulong LastBindingId;

        public override HandleType ObjectType => HandleType.DxgkCompositionObjectHandle;

        internal override string TypeName => "DxgkCompositionObject";

        // NT: only the newest buffer can be active (CCompositionSurface::GetActiveBuffer).
        internal DxgkCompositionBuffer ActiveBuffer => Buffers.Count != 0 && Buffers[0].Active ? Buffers[0] : null;

        internal DxgkCompositionBuffer GetBoundBuffer(ulong BindingId)
        {
            DxgkCompositionBuffer Active = ActiveBuffer;
            return Active?.BindingId == BindingId ? Active : null;
        }

        internal ulong Bind(DxgkCompositionBuffer Buffer)
        {
            Buffer.BindingId = ++LastBindingId;
            Buffer.Active = true;
            Buffer.Surface = this;
            Buffers.Insert(0, Buffer);
            return Buffer.BindingId;
        }

        internal void ReleaseBuffers(BinaryEmulator Instance, DxgkProcess Process)
        {
            foreach (DxgkCompositionBuffer Buffer in Buffers)
                Buffer.Release(Instance, Process);

            Buffers.Clear();
        }

        protected override void OnRelease(BinaryEmulator Instance)
        {
            ReleaseBuffers(Instance, Instance.WinHelper.DxgkProcess);
            Instance.WinHelper.Composition.Compositor.ForgetSurface(this);
        }
    }

    internal readonly record struct DxgkDirtyRect(int Left, int Top, int Right, int Bottom)
    {
        internal const int Size = 16;

        internal static DxgkDirtyRect Read(ReadOnlySpan<byte> Rect)
            => new(BinaryPrimitives.ReadInt32LittleEndian(Rect), BinaryPrimitives.ReadInt32LittleEndian(Rect.Slice(4)),
                BinaryPrimitives.ReadInt32LittleEndian(Rect.Slice(8)), BinaryPrimitives.ReadInt32LittleEndian(Rect.Slice(12)));
    }

    internal sealed class DxgkCompositionUpdate
    {
        internal readonly DxgkCompositionSurface Surface;
        internal readonly List<DxgkDirtyRect> Rects = new();

        internal DxgkCompositionUpdate(DxgkCompositionSurface Surface)
        {
            this.Surface = Surface;
        }
    }

    internal sealed class DxgkCompositionToken : DxgkNtObject
    {
        private enum TokenState
        {
            Pending,
            Completed,
            InFrame,
            Discarded,
        }

        internal readonly List<DxgkCompositionUpdate> Updates = new();
        internal ulong SynchronizationId;
        private TokenState State;

        internal int Rects;

        internal bool Notified;

        public override HandleType ObjectType => HandleType.DxgkCompositionObjectHandle;

        internal override string TypeName => "DxgkCompositionObject";

        internal void Complete(BinaryEmulator Instance)
        {
            if (State != TokenState.Pending)
                return;

            State = TokenState.Completed;
            CompositionProcess Composition = Instance.WinHelper.Composition;
            Composition.NotifyCompletedPresent(Instance, SynchronizationId);
            Composition.TokenCompleted(Instance, this);
        }

        internal void DropPresent(BinaryEmulator Instance)
        {
            if (State == TokenState.Pending)
                Discard(Instance);
        }

        internal void EnterFrame(BinaryEmulator Instance)
        {
            State = TokenState.InFrame;
            Discard(Instance);
        }

        // NT: a token discarded before it completed tells the batch side its present completed (CCompositionToken::Discard).
        internal void Discard(BinaryEmulator Instance)
        {
            if (State == TokenState.Discarded)
                return;

            if (State == TokenState.Pending && Notified)
                Instance.WinHelper.Composition.NotifyCompletedPresent(Instance, SynchronizationId);

            State = TokenState.Discarded;
            foreach (DxgkCompositionUpdate Update in Updates)
                Update.Surface.Unreference(Instance);

            Updates.Clear();
        }

        protected override void OnRelease(BinaryEmulator Instance)
        {
            Discard(Instance);
            Instance.WinHelper.Composition.RemoveToken(Rects);
        }
    }

    // A swapchain bound to a surface, CFlipExBuffer in dxgkrnl.
    internal sealed class DxgkCompositionBuffer : IDxgkPendingPresents
    {
        // CSM_BUFFER_STATISTICS as dxgi reads it into DXGI_FRAME_STATISTICS.
        private const int OffsetPresentCount = 24;
        private const int OffsetPresentRefreshCount = 28;
        private const int OffsetSyncRefreshCount = 32;
        private const int OffsetSyncQpcTime = 40;
        private const int OffsetCompositionFrame = 64;
        private const int OffsetCompositionPresentCount = 72;

        internal ulong BindingId;
        internal bool Active;
        internal DxgkCompositionSurface Surface;
        internal DxgkStorage[][] Realizations;

        internal uint Scaling;
        internal DxgkPresentPacket NewestPresent;
        internal ulong Window;
        internal WinSemaphore PresentLimit;
        internal DxgkFence FlipExFence;

        internal bool Ended;
        private bool Finished;
        private int DroppedReleases;
        private ulong ShownFenceValue;

        private DxgkPresentPacket DeferredSkipAfter;
        private ulong DeferredSkipFence;
        private int DeferredSkipReleases;
        internal readonly Queue<DxgkPresentPacket> Pending = new();

        internal readonly byte[] Statistics = new byte[DxgkCompositionSurface.StatisticsSize];
        internal bool HasStatistics;

        public bool HasPending => Pending.Count != 0;

        // Only the newest consumed present was drawn, because each frame replaces the undrawn one in its slot.
        public void RetireConsumed(BinaryEmulator Instance)
        {
            if (Ended)
            {
                RetireEnding(Instance);
                return;
            }

            DxgkPresentPacket Newest = null;
            int Released = 0;
            bool SkipDue = false;
            while (Pending.TryPeek(out DxgkPresentPacket Present) && Present.Slot != null && Present.Slot.HasConsumed(Present.Serial) && Present.BorrowDrawn)
            {
                Pending.Dequeue();
                Present.ReleaseBorrow(Instance);
                Released += Present.PresentLimitReleases;
                Newest = Present;
                SkipDue |= Present == DeferredSkipAfter;
            }

            if (Newest != null)
                Show(Instance, Newest, Released);
            if (SkipDue)
                ApplyDeferredSkip(Instance);
        }

        internal void Show(BinaryEmulator Instance, DxgkPresentPacket Present, int PresentLimitReleases)
        {
            ReleaseOlderBuffers(Instance, Present.FenceValue);
            ShownFenceValue = Math.Max(ShownFenceValue, Present.FenceValue);

            Instance.WinHelper.GetVerticalBlankClock(out _, out long Period, out long VerticalBlank);
            uint RefreshCount = (uint)(VerticalBlank / Period);
            Span<byte> Data = Statistics;
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(OffsetPresentCount), Present.PresentCount);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(OffsetPresentRefreshCount), RefreshCount);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(OffsetSyncRefreshCount), RefreshCount);
            BinaryPrimitives.WriteInt64LittleEndian(Data.Slice(OffsetSyncQpcTime), VerticalBlank);
            BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(OffsetCompositionFrame), RefreshCount);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(OffsetCompositionPresentCount), Present.PresentCount);
            HasStatistics = true;

            ReleasePresentLimit(PresentLimitReleases);
        }

        // A pending frame that names a buffer's rows keeps that buffer, so a skip behind it waits. Only a gone window skips,
        // and nothing borrows after that, so later skips merge into the first.
        internal void Skip(BinaryEmulator Instance, ulong FenceValue, int PresentLimitReleases)
        {
            if (!HoldsBorrow())
            {
                ReleaseOlderBuffers(Instance, FenceValue);
                ReleasePresentLimit(PresentLimitReleases);
                return;
            }

            DeferredSkipAfter ??= NewestPresent;
            DeferredSkipFence = Math.Max(DeferredSkipFence, FenceValue);
            DeferredSkipReleases += PresentLimitReleases;
            FrameRows.Count(FrameRows.Event.DeferredSkip);
        }

        private bool HoldsBorrow()
        {
            foreach (DxgkPresentPacket Present in Pending)
            {
                if (Present.Borrowed != null)
                    return true;
            }

            return false;
        }

        private void ApplyDeferredSkip(BinaryEmulator Instance)
        {
            ReleaseOlderBuffers(Instance, DeferredSkipFence);
            ReleasePresentLimit(DeferredSkipReleases);
            DeferredSkipAfter = null;
            DeferredSkipFence = 0;
            DeferredSkipReleases = 0;
        }

        internal void ReleasePresentLimit(int Count) => PresentLimit?.ReleaseUpToMaximum(Count);

        internal void Release(BinaryEmulator Instance, DxgkProcess Process)
        {
            if (Ended)
            {
                RetireEnding(Instance);
                return;
            }

            Ended = true;
            GuiThreadManager Gui = Instance.WinHelper.GuiManager;
            foreach (DxgkPresentPacket Present in Pending)
            {
                if (Present.Borrowed != null)
                    Gui?.Withdraw(Present.BorrowSlot, Present.BorrowSerial);
            }

            RetireEnding(Instance);
        }

        // An ended buffer keeps its storages while a frame still reads them, and gives everything back when the last is drawn.
        private void RetireEnding(BinaryEmulator Instance)
        {
            if (Finished)
                return;

            while (Pending.TryPeek(out DxgkPresentPacket Present))
            {
                if (!Present.BorrowDrawn)
                {
                    FrameRows.Count(FrameRows.Event.EndingBuffer);
                    return;
                }

                Pending.Dequeue();
                Present.ReleaseBorrow(Instance);
                DroppedReleases += Present.PresentLimitReleases;
            }

            Finished = true;
            if (DeferredSkipAfter != null)
                ApplyDeferredSkip(Instance);

            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            FlipExFence?.Signal(Instance, ShownFenceValue);
            ReleasePresentLimit(DroppedReleases);
            Process.RemovePendingPresents(this);
            foreach (DxgkStorage[] Realization in Realizations)
                DxgkStorage.Release(Instance, Process, Realization);
        }

        // NT: the present on screen keeps its buffer, and the FlipEx fence releases every older one.
        private void ReleaseOlderBuffers(BinaryEmulator Instance, ulong FenceValue)
        {
            if (FenceValue > 1)
                FlipExFence?.Signal(Instance, FenceValue - 1);
        }
    }

    // Frames that name a swapchain buffer's rows instead of a copy of them.
    internal static class FrameRows
    {
        internal enum Event
        {
            Borrowed,
            CopiedSwitch,
            CopiedStorage,
            CopiedBudget,
            CopiedFit,
            CopiedNoFence,
            GuiConversion,
            DeferredSkip,
            EndingBuffer,
            GuestEndWait,
            GuestEndTimeout,
        }

        internal static readonly bool Disabled = Environment.GetEnvironmentVariable("BROVAN_NO_FRAME_ROWS") == "1";

        private static readonly PeriodicStats Log = new PeriodicStats("BROVAN_FRAME_ROWS_STATS", "Frame rows:", Describe);
        private static readonly int Events = Enum.GetValues<Event>().Length;
        private static readonly StatsSlots Slots = new StatsSlots(Events + 1);

        internal static void Report()
        {
            if (Log.Enabled)
                Log.Report();
        }

        internal static void Count(Event What)
        {
            if (!Log.Enabled)
                return;

            long[] S = Slots.Current.Values;
            S[(int)What]++;
            Log.TickSlot(ref S[Events]);
        }

        private static void Describe(StringBuilder sb)
        {
            for (int i = 0; i < Events; i++)
                sb.Append(' ').Append((Event)i).Append('=').Append(Slots.Sum(i));
        }
    }

    // Brovan stands in for DWM, so a redirected flip is drawn straight into the window of its binding.
    internal static class DxgkComposition
    {
        internal const uint TokenModelRedirectedFlip = 2;
        internal const uint TokenModelRedirectedBlt = 3;
        internal const uint ScalingNone = 1;
        internal const uint TokenModelComposition = 7;
        internal const int OffsetTokenBindingId = 8;

        private const uint FormatR8G8B8A8 = 28;
        private const uint FormatR8G8B8A8Srgb = 29;
        private const uint FormatB8G8R8A8 = 87;
        private const uint FormatB8G8R8X8 = 88;
        private const uint FormatB8G8R8A8Srgb = 91;
        private const uint FormatB8G8R8X8Srgb = 93;

        internal static bool IsPresentableFormat(uint Format) => Format is FormatR8G8B8A8 or FormatR8G8B8A8Srgb or FormatB8G8R8A8
            or FormatB8G8R8X8 or FormatB8G8R8A8Srgb or FormatB8G8R8X8Srgb;

        internal static bool TryPresent(BinaryEmulator Instance, DxgkPresentPacket Present)
        {
            DxgkCompositionBuffer Buffer = Present.Buffer;
            if (Buffer.Ended || Present.Index >= Buffer.Realizations.Length)
            {
                Present.Drop();
                return true;
            }

            if (Buffer.Pending.Count >= MemoryBudget.DxgkPendingPresents)
                return false;

            // A present that is not drawn shows after the presents before it, which keeps the statistics in order.
            Compositor Compositor = Instance.WinHelper.Composition.Compositor;
            bool Undrawn;
            if (Buffer.Window != 0)
            {
                Undrawn = !Compositor.TryTakeBase(Instance, Present) && !TryHandToWindow(Instance, Buffer.Window, Buffer.Realizations[Present.Index],
                    Buffer.Scaling, 0, 0, BorrowerOf(Present), out Present.Slot, out Present.Serial);
            }
            else
            {
                Undrawn = !Compositor.TryTakeContent(Instance, Present);
                if (Undrawn)
                    MarkUndrawn(Present);
            }

            Buffer.Pending.Enqueue(Present);
            Buffer.NewestPresent = Present;
            Instance.WinHelper.DxgkProcess.AddPendingPresents(Buffer);
            if (Undrawn)
                Buffer.RetireConsumed(Instance);

            return true;
        }

        // Without a FlipEx fence the guest learns of no buffer release, so it may write a buffer whose frame is still drawn.
        private static DxgkPresentPacket BorrowerOf(DxgkPresentPacket Present)
        {
            if (Present.Buffer.FlipExFence != null)
                return Present;

            FrameRows.Count(FrameRows.Event.CopiedNoFence);
            return null;
        }

        internal static void HandBack(BinaryEmulator Instance, DxgkPresentPacket Present)
        {
            DxgkCompositionBuffer Buffer = Present.Buffer;
            if (Buffer.Ended || !TryHandToWindow(Instance, Buffer.Window, Buffer.Realizations[Present.Index], Buffer.Scaling, 0, 0, BorrowFor: null,
                    out Present.Slot, out Present.Serial))
                MarkUndrawn(Present);
        }

        // The window is on another surface now, and no present may follow.
        internal static void ShowAgain(BinaryEmulator Instance, WinWindow Window)
        {
            if (Window.SwapChainSurface is DxgkCompositionSurface { ActiveBuffer: { Ended: false, NewestPresent: DxgkPresentPacket Present } Buffer } && Buffer.Window == Window.Hwnd
                && !Instance.WinHelper.Composition.Compositor.HasTargets(Window.Hwnd))
                TryHandToWindow(Instance, Window.Hwnd, Buffer.Realizations[Present.Index], Buffer.Scaling, 0, 0, BorrowFor: null, out _, out _);
        }

        // NT: a present that passed the window check shows, even when its window went before it ran.
        internal static void MarkUndrawn(DxgkPresentPacket Present)
        {
            Present.Slot = UndrawnSlot;
            Present.Serial = 0;
        }

        private static readonly GuiThreadManager.FrameSlot UndrawnSlot = new();

        // The source origin is the client's origin in the storage. A frame not handed over gets a slot that counts as drawn.
        // Only a caller that enqueues BorrowFor in its buffer's Pending under the same lock passes it, so that queue releases
        // the borrow once the frame is consumed.
        internal static bool TryHandToWindow(BinaryEmulator Instance, ulong Window, DxgkStorage[] Realization, uint Scaling, int SourceLeft, int SourceTop,
            DxgkPresentPacket BorrowFor, out GuiThreadManager.FrameSlot Slot, out long Serial)
        {
            WinWindow Shown = Realization.Length == 1 ? Instance.WinHelper.GetWindow(Window) : null;
            if (Shown != null && Instance.WinHelper.CanShowFrames(Shown) && TryCreateFrame(Instance, Shown, Realization[0], Scaling, SourceLeft, SourceTop, BorrowFor != null, out GdiPrimitive Frame))
            {
                DxgkProcess Process = Instance.WinHelper.DxgkProcess;
                bool Borrows = Frame.Rows != IntPtr.Zero;
                if (Borrows)
                {
                    Realization[0].AddReference();
                    Process.BorrowedPresents++;
                }

                bool Taken = Instance.WinHelper.TrySubmitFrame(Shown, Frame, out Slot, out Serial, out bool ReadsRows);
                if (Taken && ReadsRows == Borrows)
                {
                    if (Borrows)
                    {
                        BorrowFor.Borrowed = Realization[0];
                        BorrowFor.BorrowSlot = Slot;
                        BorrowFor.BorrowSerial = Serial;
                    }

                    return true;
                }

                if (Borrows)
                {
                    Realization[0].Release(Instance, Process);
                    Process.BorrowedPresents--;
                }

                if (Taken)
                    return true;
            }

            Slot = UndrawnSlot;
            Serial = 0;
            return false;
        }

        internal static bool IsReadable(DxgkStorage Block) => IsPresentableFormat(Block.Format) && HasRows(Block);

        internal static bool HasRows(DxgkStorage Block)
        {
            int Width = (int)Block.Width;
            int Height = (int)Block.Height;
            return Win32kHelper.IsBlitExtentValid(Width, Height) && Block.Pitch >= (ulong)Width * 4
                   && (ulong)Block.Pitch * (ulong)(Height - 1) + (ulong)Width * 4 <= Block.Size;
        }

        internal static DxgkDirtyRect ClampRect(DxgkStorage Block, in DxgkDirtyRect Rect)
            => new(Math.Clamp(Rect.Left, 0, (int)Block.Width), Math.Clamp(Rect.Top, 0, (int)Block.Height), Math.Clamp(Rect.Right, 0, (int)Block.Width),
                Math.Clamp(Rect.Bottom, 0, (int)Block.Height));

        internal static void CopyRect(DxgkStorage Block, uint[] Target, in DxgkDirtyRect Rect)
        {
            DxgkDirtyRect Clamped = ClampRect(Block, Rect);
            if (Clamped.Left < Clamped.Right && Clamped.Top < Clamped.Bottom)
                CopyRows(Block, Target, (int)Block.Width, Clamped, 0, 0, Opaque: Block.Format is FormatB8G8R8X8 or FormatB8G8R8X8Srgb);
        }

        private static unsafe void CopyRows(DxgkStorage Block, uint[] Target, int TargetWidth, in DxgkDirtyRect Rect, int SourceLeft, int SourceTop, bool Opaque)
        {
            int Columns = Rect.Right - Rect.Left;
            bool SwapRedBlue = Block.Format is FormatR8G8B8A8 or FormatR8G8B8A8Srgb;
            byte* Source = (byte*)Block.Memory;
            for (int Row = Rect.Top; Row < Rect.Bottom; Row++)
            {
                ReadOnlySpan<uint> Line = new(Source + (long)(Row + SourceTop) * Block.Pitch + (Rect.Left + SourceLeft) * 4L, Columns);
                Span<uint> Into = Target.AsSpan(Row * TargetWidth + Rect.Left, Columns);
                if (SwapRedBlue)
                    BlitRows.CopySwappingRedBlue(Line, Into);
                else if (Opaque)
                    BlitRows.CopyAsOpaque(Line, Into);
                else
                    Line.CopyTo(Into);

                if (Opaque && SwapRedBlue)
                    SetOpaque(Into);
            }
        }

        private static void SetOpaque(Span<uint> Pixels)
        {
            int Index = 0;
            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> Alpha = Vector128.Create(0xFF000000u);
                for (; Index <= Pixels.Length - Vector128<uint>.Count; Index += Vector128<uint>.Count)
                    (Vector128.Create(Pixels.Slice(Index)) | Alpha).CopyTo(Pixels.Slice(Index));
            }

            for (; Index < Pixels.Length; Index++)
                Pixels[Index] |= 0xFF000000u;
        }

        // The part of a block a frame can name where it is, the part TryCreateFrame would copy. A host may read every named row
        // for the whole pitch.
        internal static bool TryPlaceRows(uint Scaling, int Width, int Height, uint Pitch, ulong Size, int SourceLeft, int SourceTop, int ClientWidth,
            int ClientHeight, out int Columns, out int Rows)
        {
            Columns = Width;
            Rows = Height;
            if (Scaling == ScalingNone && Win32kHelper.IsBlitExtentValid(ClientWidth, ClientHeight))
            {
                if (SourceLeft != 0 || SourceTop != 0 || ClientWidth > Width || ClientHeight > Height)
                    return false;

                Columns = ClientWidth;
                Rows = ClientHeight;
            }

            return Pitch <= int.MaxValue && (ulong)Pitch * (ulong)Rows <= Size;
        }

        private static bool TryBorrowRows(BinaryEmulator Instance, ulong Hwnd, DxgkStorage Block, uint Scaling, int SourceLeft, int SourceTop, int ClientWidth,
            int ClientHeight, out GdiPrimitive Frame)
        {
            Frame = default;
            FrameRows.Event Copy;
            if (FrameRows.Disabled)
                Copy = FrameRows.Event.CopiedSwitch;
            else if (!Block.HasHostMemory)
                Copy = FrameRows.Event.CopiedStorage;
            else if (Instance.WinHelper.DxgkProcess.BorrowedPresents >= MemoryBudget.DxgkBorrowedPresents)
                Copy = FrameRows.Event.CopiedBudget;
            else if (!TryPlaceRows(Scaling, (int)Block.Width, (int)Block.Height, Block.Pitch, Block.Size, SourceLeft, SourceTop, ClientWidth, ClientHeight,
                    out int Columns, out int Rows))
                Copy = FrameRows.Event.CopiedFit;
            else
            {
                Frame = Instance.WinHelper.CreateGdiBlit(Hwnd, Hdc: 0, Left: 0, Top: 0, ClientWidth, ClientHeight, Pixels: null, Pooled: false, Columns, Rows,
                    Win32kHelper.SrcCopyRop);
                Frame.Rows = Block.Memory;
                Frame.RowPitch = (int)Block.Pitch;
                Frame.RowsRedFirst = Block.Format is FormatR8G8B8A8 or FormatR8G8B8A8Srgb;
                FrameRows.Count(FrameRows.Event.Borrowed);
                return true;
            }

            FrameRows.Count(Copy);
            return false;
        }

        private static bool TryCreateFrame(BinaryEmulator Instance, WinWindow Window, DxgkStorage Block, uint Scaling, int SourceLeft, int SourceTop, bool Borrow,
            out GdiPrimitive Frame)
        {
            Frame = default;
            ulong Hwnd = Window.Hwnd;
            int Width = (int)Block.Width;
            int Height = (int)Block.Height;
            if (!HasRows(Block))
                return false;

            Win32kHelper.GetClientSize(Instance, Window, out int ClientWidth, out int ClientHeight);
            if (Borrow && TryBorrowRows(Instance, Hwnd, Block, Scaling, SourceLeft, SourceTop, ClientWidth, ClientHeight, out Frame))
                return true;

            if (Scaling == ScalingNone && Win32kHelper.IsBlitExtentValid(ClientWidth, ClientHeight))
            {
                uint[] Client = Win32kHelper.RentGuiPixels(ClientWidth * ClientHeight, out bool ClientPooled);
                SourceLeft = Math.Clamp(SourceLeft, 0, Width);
                SourceTop = Math.Clamp(SourceTop, 0, Height);
                int Columns = Math.Min(Width - SourceLeft, ClientWidth);
                int Rows = Math.Min(Height - SourceTop, ClientHeight);
                if (Columns < ClientWidth)
                {
                    for (int Row = 0; Row < Rows; Row++)
                        Client.AsSpan(Row * ClientWidth + Columns, ClientWidth - Columns).Clear();
                }

                Client.AsSpan(Rows * ClientWidth, (ClientHeight - Rows) * ClientWidth).Clear();
                CopyRows(Block, Client, ClientWidth, new DxgkDirtyRect(0, 0, Columns, Rows), SourceLeft, SourceTop, Opaque: false);
                Frame = Instance.WinHelper.CreateGdiBlit(Hwnd, Hdc: 0, Left: 0, Top: 0, ClientWidth, ClientHeight, Client, ClientPooled, ClientWidth,
                    ClientHeight, Win32kHelper.SrcCopyRop);
                return true;
            }

            uint[] Pixels = Win32kHelper.RentGuiPixels(Width * Height, out bool Pooled);
            CopyRows(Block, Pixels, Width, new DxgkDirtyRect(0, 0, Width, Height), 0, 0, Opaque: false);
            Frame = Instance.WinHelper.CreateGdiBlit(Hwnd, Hdc: 0, Left: 0, Top: 0, ClientWidth, ClientHeight, Pixels, Pooled, Width, Height,
                Win32kHelper.SrcCopyRop);
            return true;
        }
    }
}
