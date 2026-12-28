using System.Collections.Generic;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal abstract class DxgkPacket
    {
        internal virtual int FenceReferences => 0;

        internal virtual bool WaitsOnFences => false;

        internal abstract bool TryRun(BinaryEmulator Instance);

        internal virtual void Retire(BinaryEmulator Instance)
        {
        }

        internal virtual void Discard(BinaryEmulator Instance)
        {
        }
    }

    internal abstract class DxgkFencePacket : DxgkPacket
    {
        internal DxgkFence[] Fences;
        internal ulong[] Values;

        internal override int FenceReferences => Fences.Length;
    }

    // NT sets Start when the work begins, and a WARP thread in the guest sets Finish when it ends (WARPGPUCMDSYNC).
    internal sealed class DxgkSubmitPacket : DxgkPacket
    {
        private WinEvent? Start;
        private WinEvent? Finish;

        internal DxgkSubmitPacket(WinEvent? Start, WinEvent? Finish)
        {
            this.Start = Start;
            this.Finish = Finish;
            Start?.MarkKept();
            Finish?.HoldAtHost();
        }

        internal override void Retire(BinaryEmulator Instance) => Discard(Instance);

        internal override void Discard(BinaryEmulator Instance)
        {
            DropStart();
            DropFinish();
        }

        private void DropStart()
        {
            Start?.ReleaseKept();
            Start = null;
        }

        private void DropFinish()
        {
            Finish?.EndHoldAtHost();
            Finish = null;
        }

        internal override bool TryRun(BinaryEmulator Instance)
        {
            if (Start != null)
            {
                Start.SetState(true);
                DropStart();
            }

            if (Finish == null)
                return true;

            using RankedLock.Scope StateScope = Finish.EnterStateScope();
            if (!Finish.TryAcquireFor(Instance, null, out _))
                return false;

            DropFinish();
            return true;
        }
    }

    internal sealed class DxgkSignalPacket : DxgkFencePacket
    {
        internal override bool TryRun(BinaryEmulator Instance)
        {
            Apply(Instance);
            return true;
        }

        internal override void Retire(BinaryEmulator Instance) => Apply(Instance);

        private void Apply(BinaryEmulator Instance)
        {
            for (int Index = 0; Index < Fences.Length; Index++)
                Fences[Index].Signal(Instance, Values[Index]);
        }
    }

    internal sealed class DxgkWaitPacket : DxgkFencePacket
    {
        internal override bool WaitsOnFences => true;

        internal override bool TryRun(BinaryEmulator Instance) => DxgkFenceWaiter.AreSatisfied(Fences, Values, WaitAny: false);
    }

    // NT: a redirected flip reaches the compositor once the work before it on its context is done.
    internal sealed class DxgkPresentPacket : DxgkPacket
    {
        internal DxgkCompositionBuffer Buffer;
        internal uint Index;
        internal ulong FenceValue;
        internal uint PresentCount;
        internal int PresentLimitReleases;
        internal GuiThreadManager.FrameSlot Slot;
        internal long Serial;

        // The storage a frame names the rows of, held until that frame is consumed. HandBack can replace Slot and Serial, so
        // the borrow keeps its own.
        internal DxgkStorage Borrowed;
        internal GuiThreadManager.FrameSlot BorrowSlot;
        internal long BorrowSerial;

        internal bool BorrowDrawn => Borrowed == null || BorrowSlot.HasConsumed(BorrowSerial);

        internal void ReleaseBorrow(BinaryEmulator Instance)
        {
            if (Borrowed == null)
                return;

            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            Borrowed.Release(Instance, Process);
            Borrowed = null;
            Process.BorrowedPresents--;
        }

        internal override bool TryRun(BinaryEmulator Instance) => DxgkComposition.TryPresent(Instance, this);

        internal override void Retire(BinaryEmulator Instance) => Drop();

        internal override void Discard(BinaryEmulator Instance) => Drop();

        internal void Drop() => Buffer.ReleasePresentLimit(PresentLimitReleases);
    }

    // NT: a redirected BLT copies into the surface once the work before it on its context is done, then reaches DWM.
    internal sealed class DxgkBltPresentPacket : DxgkPacket
    {
        // Held by the packet. Surface is null when the destination is not the window's surface, so nothing is drawn.
        internal DxgkStorage Source;
        internal DxgkStorage Destination;
        internal DxgkRedirectionSurface Surface;

        internal DxgkDirtyRect SourceRect;
        internal DxgkDirtyRect[] SubRects = [];
        internal ulong Window;

        // The presenting window's client area inside its top level's window rect.
        internal int ClientLeft;
        internal int ClientTop;
        internal int ClientWidth;
        internal int ClientHeight;

        internal WinEvent Event;
        private bool Copied;

        internal void Hold()
        {
            Event?.MarkKept();
            Source.AddReference();
            Destination.AddReference();
            Surface?.Reference();
        }

        internal void Release(BinaryEmulator Instance)
        {
            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            DropSubRects(Process);
            Event?.ReleaseKept();
            Source.Release(Instance, Process);
            Destination.Release(Instance, Process);
            Surface?.Unreference(Instance);
        }

        private void DropSubRects(DxgkProcess Process)
        {
            Process.ReleaseSubRectBytes((ulong)SubRects.Length * DxgkDirtyRect.Size);
            SubRects = [];
        }

        internal override bool TryRun(BinaryEmulator Instance)
        {
            if (!Copied)
            {
                Copied = true;
                DxgkStorage.WarpBlt(Source, Destination, SourceRect, SubRects, (long)ClientLeft - SourceRect.Left, (long)ClientTop - SourceRect.Top,
                    new DxgkDirtyRect(ClientLeft, ClientTop, ClientLeft + ClientWidth, ClientTop + ClientHeight));
                DropSubRects(Instance.WinHelper.DxgkProcess);
            }

            if (Surface == null)
                Event?.SetState(true);
            else if (!Surface.TryPresent(Instance, this))
                return false;

            Release(Instance);
            return true;
        }

        internal override void Retire(BinaryEmulator Instance) => Release(Instance);

        internal override void Discard(BinaryEmulator Instance) => Release(Instance);
    }

    internal sealed class DxgkTokenPacket : DxgkPacket
    {
        internal DxgkCompositionToken Token;

        internal override bool TryRun(BinaryEmulator Instance)
        {
            Token.Complete(Instance);
            Token.Unreference(Instance);
            return true;
        }

        internal override void Retire(BinaryEmulator Instance) => TryRun(Instance);

        internal override void Discard(BinaryEmulator Instance)
        {
            Token.DropPresent(Instance);
            Token.Unreference(Instance);
        }
    }

    // The wake scan runs blocked contexts, because any guest path can set a finish event.
    internal sealed class DxgkGpu
    {
        private readonly DxgkProcess Process;
        private readonly List<DxgkContext> Blocked = new();
        private int QueuedPackets;
        private int QueuedFenceWaits;

        internal DxgkGpu(DxgkProcess Owner)
        {
            Process = Owner;
        }

        internal bool HasBlocked => Blocked.Count != 0;

        // Only a fence wait polls fence values, so only it needs a scan when a fence changes.
        internal bool HasFenceWaits => QueuedFenceWaits != 0;

        internal bool TryEnqueue(BinaryEmulator Instance, DxgkContext Context, DxgkPacket Packet)
        {
            if (Context.Device.Faulted)
            {
                Packet.Discard(Instance);
                return true;
            }

            if (QueuedPackets >= MemoryBudget.DxgkQueuedPackets || !Process.TryReserveFenceReferences(Packet.FenceReferences))
                return false;

            Context.Packets.Enqueue(Packet);
            QueuedPackets++;
            if (Packet.WaitsOnFences)
                QueuedFenceWaits++;

            Advance(Instance, Context);
            return true;
        }

        internal void Run(BinaryEmulator Instance)
        {
            for (int Index = Blocked.Count - 1; Index >= 0; Index--)
            {
                if (Index < Blocked.Count)
                    Advance(Instance, Blocked[Index]);
            }
        }

        // NT: queued work finishes when its context goes, without waiting for finish events.
        internal void Finish(BinaryEmulator Instance, DxgkContext Context)
        {
            while (Context.Packets.Count != 0)
                Remove(Context).Retire(Instance);

            Unblock(Context);
        }

        internal void Discard(BinaryEmulator Instance, DxgkContext Context)
        {
            while (Context.Packets.Count != 0)
                Remove(Context).Discard(Instance);

            Unblock(Context);
        }

        private void Advance(BinaryEmulator Instance, DxgkContext Context)
        {
            while (Context.Packets.TryPeek(out DxgkPacket Packet))
            {
                if (!Packet.TryRun(Instance))
                {
                    if (!Context.IsBlocked)
                    {
                        Context.IsBlocked = true;
                        Blocked.Add(Context);
                    }

                    return;
                }

                Remove(Context);
            }

            Unblock(Context);
        }

        private void Unblock(DxgkContext Context)
        {
            if (Context.IsBlocked)
            {
                Context.IsBlocked = false;
                Blocked.Remove(Context);
            }
        }

        private DxgkPacket Remove(DxgkContext Context)
        {
            DxgkPacket Packet = Context.Packets.Dequeue();
            QueuedPackets--;
            if (Packet.WaitsOnFences)
                QueuedFenceWaits--;

            Process.ReleaseFenceReferences(Packet.FenceReferences);
            return Packet;
        }
    }
}
