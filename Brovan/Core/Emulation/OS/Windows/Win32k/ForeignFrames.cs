using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // One block is on the screen, one is under way and one waits, so there is always one for the next frame.
    internal sealed class ForeignFrameQueue
    {
        internal const int Blocks = 3;
        private const int None = -1;

        private int Shown = None;
        private int Flying = None;
        private int Waiting = None;
        private long FlyingSerial;
        private long WaitingSerial;

        internal bool IsFlying => Flying != None;

        // A newer frame takes the block of the one that waits.
        internal int Take(long Serial)
        {
            if (Waiting == None)
            {
                for (Waiting = 0; Waiting == Shown || Waiting == Flying;)
                    Waiting++;
            }

            WaitingSerial = Serial;
            return Waiting;
        }

        internal void Cancel() => Waiting = None;

        internal bool TryStart(out int Block, out long Serial)
        {
            (Block, Serial) = (Waiting, WaitingSerial);
            if (Flying != None || Waiting == None)
                return false;

            (Flying, FlyingSerial, Waiting) = (Waiting, WaitingSerial, None);
            return true;
        }

        // -1 when the frame is not the one under way.
        internal int End(long Serial, bool OnScreen)
        {
            if (Flying == None || Serial != FlyingSerial)
                return None;

            int Block = Flying;
            Flying = None;
            if (OnScreen)
                Shown = Block;

            return Block;
        }
    }

    // Under KernelLock. The process that owns the window draws its frames, and the process that owns the root shows them.
    internal sealed class ForeignFrames
    {
        private const int HeaderBytes = 32;
        private const int PixelBytes = sizeof(uint);
        private const int MaxViews = ForeignFrameQueue.Blocks + 1;

        private readonly BinaryEmulator Instance;
        private readonly AnnouncedWork Shows = new("frames of other processes");

        // Serials do not start again with a new target, so a late answer of the old one names no frame of the new one.
        private long LastSerial;

        // The place of a block can name another one later, a number of /proc for example. This number never does.
        private ulong LastBlock;

        private readonly Dictionary<ulong, Outgoing> Drawn = new();
        private readonly Dictionary<ulong, Incoming> Shown = new();
        private readonly List<View> Closing = new();
        private ulong BlockBytes;
        private bool BudgetReported;
        private bool Ended;

        // Read without the lock. The frames that are shown, and the answers and views that wait for the GUI thread.
        private int Showing;
        private int Waiting;
        private int SeenLayout;

        internal ForeignFrames(BinaryEmulator Instance) => this.Instance = Instance;

        private enum Event
        {
            Sent,
            Shown,
            Refused,
            NoMemory,
            Again,
        }

        private static readonly PeriodicStats Log = new PeriodicStats("BROVAN_FOREIGN_FRAME_STATS", "Foreign frames:", Describe);
        private static readonly long[] Counts = new long[Enum.GetValues<Event>().Length];

        private static void Count(Event What)
        {
            if (!Log.Enabled)
                return;

            Counts[(int)What]++;
            Log.Tick();
        }

        private static void Describe(StringBuilder Builder)
        {
            for (int i = 0; i < Counts.Length; i++)
                Builder.Append(' ').Append((Event)i).Append('=').Append(Counts[i]);
        }

        private sealed class Block
        {
            internal ulong Number;
            internal GuestSharedMemory Memory;
            internal ulong Bytes;
            internal int SourceWidth;
            internal int SourceHeight;
            internal int Width;
            internal int Height;
        }

        private sealed class Outgoing
        {
            internal readonly ulong Hwnd;
            internal readonly RemoteGuestProcess Root;
            internal readonly GuiThreadManager.FrameSlot Slot = new();
            internal readonly ForeignFrameQueue Queue = new();
            internal readonly Block[] Blocks = new Block[ForeignFrameQueue.Blocks];
            internal bool Refused;
            internal bool Ended;

            internal Outgoing(ulong Hwnd, RemoteGuestProcess Root)
            {
                this.Hwnd = Hwnd;
                this.Root = Root;
            }
        }

        private sealed class View
        {
            internal readonly ulong Number;
            internal readonly ulong Bytes;
            internal readonly GuestSharedMemory Memory;
            internal GuiThreadManager.FrameSlot Slot;
            internal long Serial;

            internal View(ulong Number, ulong Bytes, GuestSharedMemory Memory)
            {
                this.Number = Number;
                this.Bytes = Bytes;
                this.Memory = Memory;
            }

            internal bool IsRead => Slot != null && !Slot.HasConsumed(Serial);
        }

        private sealed class Incoming
        {
            internal readonly ulong Hwnd;
            internal readonly RemoteGuestProcess Sender;
            internal readonly List<View> Views = new();
            internal View Newest;
            internal int SourceWidth;
            internal int SourceHeight;
            internal int Width;
            internal int Height;

            // The sender's frame that has no answer yet.
            internal long Owed;

            // On the surface of the root. The frame covers Area, and Clip is what no window above it covers.
            internal ulong Root;
            internal int X;
            internal int Y;
            internal GdiClipRect[] Area = Array.Empty<GdiClipRect>();
            internal GdiClipRect[] Clip = Array.Empty<GdiClipRect>();

            internal Incoming(ulong Hwnd, RemoteGuestProcess Sender)
            {
                this.Hwnd = Hwnd;
                this.Sender = Sender;
            }
        }

        internal bool HasIncoming => Shown.Count != 0;

        internal bool IsDue => DelayMs(Instance.WakeSignal) == HostWorkDelay.Due;

        internal int DelayMs(WakeSignal Wake)
        {
            if (Volatile.Read(ref Showing) != 0 && Volatile.Read(ref SeenLayout) != Instance.WinHelper.WindowLayout)
                return HostWorkDelay.Due;

            return Volatile.Read(ref Waiting) != 0 ? Shows.DelayMs(Wake) : HostWorkDelay.Quiet;
        }

        internal bool AwaitsHostWork
        {
            get
            {
                foreach (Outgoing Out in Drawn.Values)
                {
                    if (Out.Queue.IsFlying)
                        return true;
                }

                foreach (Incoming In in Shown.Values)
                {
                    if (In.Owed != 0)
                        return true;
                }

                return false;
            }
        }

        private void CountWork()
        {
            int Owing = Closing.Count;
            foreach (Incoming In in Shown.Values)
                Owing += In.Owed != 0 ? 1 : 0;

            Volatile.Write(ref Showing, Shown.Count);
            Volatile.Write(ref Waiting, Owing);
        }

        // Takes the pixels, whatever it returns, and has read the rows when it does.
        internal bool TrySubmit(WinWindow Window, in GdiPrimitive Frame, out GuiThreadManager.FrameSlot Slot, out long Serial)
        {
            Slot = null;
            Serial = 0;
            try
            {
                if (Ended || !Win32kHelper.IsBlitExtentValid(Frame.SourceWidth, Frame.SourceHeight) || FindOutgoing(Window) is not { } Out)
                    return false;

                int Index = Out.Queue.Take(++LastSerial);
                if (!TryFill(ref Out.Blocks[Index], Frame))
                {
                    // The frame that waited in the block is lost too.
                    Count(Event.NoMemory);
                    Out.Queue.Cancel();
                    Out.Refused = true;
                    Out.Slot.Consume(LastSerial);
                    return false;
                }

                (Slot, Serial) = (Out.Slot, LastSerial);
                Out.Refused = false;
                Start(Out);
                return true;
            }
            finally
            {
                if (Frame.PixelsPooled)
                    ArrayPool<uint>.Shared.Return(Frame.Pixels);
            }
        }

        private Outgoing FindOutgoing(WinWindow Window)
        {
            WinSysHelper Helper = Instance.WinHelper;
            if (Helper.GetSessionRoot(Window) is not { Foreign: not null } Root || !Helper.TryFindUserHandleOwner(Root.Hwnd, out MemberIncarnation Owner, out uint ProcessId))
                return null;

            if (Drawn.TryGetValue(Window.Hwnd, out Outgoing Out))
            {
                if (Out.Root.Incarnation == Owner)
                    return Out;

                EndOutgoing(Out);
            }

            return Drawn[Window.Hwnd] = new Outgoing(Window.Hwnd, RemoteGuestProcess.ForQuery(ProcessId, Owner, Instance));
        }

        private unsafe bool TryFill(ref Block Into, in GdiPrimitive Frame)
        {
            ulong Needed = (ulong)Frame.SourceWidth * (ulong)Frame.SourceHeight * PixelBytes;
            if (Into == null || Into.Bytes < Needed || Into.Bytes / 4 > Needed)
            {
                Drop(ref Into);
                ulong Bytes = Needed + Needed / 4;
                if (BlockBytes + Bytes > MemoryBudget.ForeignFrameBytes || GuestSharedMemory.Create(Bytes) is not { } Memory)
                {
                    if (!BudgetReported)
                        Utils.LogError($"[-] No session memory for a frame of {Frame.SourceWidth}x{Frame.SourceHeight} that another process shows.");
                    BudgetReported = true;
                    return false;
                }

                Into = new Block { Number = ++LastBlock, Memory = Memory, Bytes = Bytes };
                BlockBytes += Bytes;
            }

            for (int Row = 0; Row < Frame.SourceHeight; Row++)
            {
                ReadOnlySpan<uint> Line = Frame.Rows != IntPtr.Zero ? BlitRows.RowAt(Frame, Row) : Frame.Pixels.AsSpan(Row * Frame.SourceWidth, Frame.SourceWidth);
                Span<uint> Target = new((uint*)Into.Memory.Pointer + (long)Row * Frame.SourceWidth, Frame.SourceWidth);
                if (Frame.RowsRedFirst)
                    BlitRows.CopySwappingRedBlue(Line, Target);
                else
                    Line.CopyTo(Target);
            }

            (Into.SourceWidth, Into.SourceHeight) = (Frame.SourceWidth, Frame.SourceHeight);
            (Into.Width, Into.Height) = (Frame.X2 - Frame.X1, Frame.Y2 - Frame.Y1);
            return true;
        }

        private void Drop(ref Block Which)
        {
            if (Which == null)
                return;

            BlockBytes -= Which.Bytes;
            Which.Memory.Dispose();
            Which = null;
        }

        private void Start(Outgoing Out)
        {
            if (!Out.Queue.TryStart(out int Index, out long Serial))
                return;

            Block Sent = Out.Blocks[Index];
            byte[] Input = new byte[HeaderBytes + Encoding.UTF8.GetByteCount(Sent.Memory.Location)];
            BinaryPrimitives.WriteInt32LittleEndian(Input, Sent.SourceWidth);
            BinaryPrimitives.WriteInt32LittleEndian(Input.AsSpan(4), Sent.SourceHeight);
            BinaryPrimitives.WriteInt32LittleEndian(Input.AsSpan(8), Sent.Width);
            BinaryPrimitives.WriteInt32LittleEndian(Input.AsSpan(12), Sent.Height);
            BinaryPrimitives.WriteUInt64LittleEndian(Input.AsSpan(16), Sent.Bytes);
            BinaryPrimitives.WriteUInt64LittleEndian(Input.AsSpan(24), Sent.Number);
            Encoding.UTF8.GetBytes(Sent.Memory.Location, Input.AsSpan(HeaderBytes));
            Count(Event.Sent);
            RemoteCalls.Post(Instance, new ShowCall(this, Out, Serial, Input));
        }

        private void EndFrame(Outgoing Out, long Serial, bool OnScreen)
        {
            if (Out.Ended || Out.Queue.End(Serial, OnScreen) < 0)
                return;

            Count(OnScreen ? Event.Shown : Event.Refused);
            Out.Refused |= !OnScreen;
            Out.Slot.Consume(Serial);
            Instance.WakeSignal.Bump();
            Start(Out);
        }

        // The producers wait for the slot, so every end consumes it.
        private void EndOutgoing(Outgoing Out)
        {
            Out.Ended = true;
            Drawn.Remove(Out.Hwnd);
            for (int i = 0; i < Out.Blocks.Length; i++)
                Drop(ref Out.Blocks[i]);

            Out.Slot.Consume(long.MaxValue);
            Instance.WakeSignal.Bump();
            SessionPump.Ring(Out.Root.Incarnation.Slot);
        }

        // The process of the root looks at the places of its frames on each ring.
        internal void WindowPublished(ulong Hwnd)
        {
            if (Drawn.Count != 0 && Drawn.TryGetValue(Hwnd, out Outgoing Out))
                SessionPump.Ring(Out.Root.Incarnation.Slot);
        }

        internal void WindowDestroyed(ulong Hwnd)
        {
            if (Drawn.Count != 0 && Drawn.TryGetValue(Hwnd, out Outgoing Out))
                EndOutgoing(Out);
        }

        // A root went to another process, or a frame came too early for it. The producers draw again.
        internal void HearRoots()
        {
            if (Drawn.Count == 0)
                return;

            foreach (Outgoing Out in Drawn.Values.ToArray())
            {
                WinWindow Window = Instance.WinHelper.GetWindow(Out.Hwnd);
                WinWindow Root = Instance.WinHelper.GetSessionRoot(Window);
                bool Moved = Root?.Foreign == null || !Instance.WinHelper.TryFindUserHandleOwner(Root.Hwnd, out MemberIncarnation Owner, out _) || Owner != Out.Root.Incarnation;
                if (Moved)
                    EndOutgoing(Out);
                else if (!Out.Refused)
                    continue;

                Out.Refused = false;
                if (Window != null)
                    Instance.WinHelper.ShowFramesAgain(Window);
            }
        }

        internal NTSTATUS Receive(in MemberIncarnation Sender, ulong Hwnd, long Serial, ReadOnlySpan<byte> Input)
        {
            if (Ended || Input.Length <= HeaderBytes || Serial <= 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            int SourceWidth = BinaryPrimitives.ReadInt32LittleEndian(Input);
            int SourceHeight = BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(4));
            int Width = BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(8));
            int Height = BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(12));
            ulong Bytes = BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(16));
            ulong Number = BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(24));
            if (!Win32kHelper.IsBlitExtentValid(SourceWidth, SourceHeight) || !Win32kHelper.IsBlitExtentValid(Width, Height)
                || Bytes < (ulong)SourceWidth * (ulong)SourceHeight * PixelBytes || Bytes > MemoryBudget.ForeignFrameBytes)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            // Other bits of the value name the same window.
            Hwnd = Instance.WinHelper.GetSessionWindow(Hwnd)?.Hwnd ?? 0;
            if (!IsShownHere(Hwnd) || !Instance.WinHelper.TryFindUserHandleOwner(Hwnd, out MemberIncarnation Owner, out uint ProcessId) || Owner != Sender)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Shown.TryGetValue(Hwnd, out Incoming In) && In.Sender.Incarnation != Sender)
            {
                EndIncoming(In);
                In = null;
            }

            if (In == null)
            {
                In = new Incoming(Hwnd, RemoteGuestProcess.ForQuery(ProcessId, Sender, Instance));
                Shown.Add(Hwnd, In);
            }

            View Rows = FindView(In, Number, Encoding.UTF8.GetString(Input.Slice(HeaderBytes)), Bytes);
            if (Rows == null)
                return NTSTATUS.STATUS_NO_MEMORY;

            bool Placed = In.Newest != null && (In.Width, In.Height) == (Width, Height);
            In.Newest = Rows;
            (In.SourceWidth, In.SourceHeight, In.Width, In.Height) = (SourceWidth, SourceHeight, Width, Height);
            CheckPlaces(!Placed);
            bool Taken = Shown.GetValueOrDefault(Hwnd) == In && Show(In);
            In.Owed = Taken ? Serial : 0;
            CountWork();
            return Taken ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_DEVICE_NOT_READY;
        }

        private bool IsShownHere(ulong Hwnd)
            => Instance.WinHelper.GetSessionWindow(Hwnd) is { Foreign: not null, Linked: true } Window && Instance.WinHelper.GetSessionRoot(Window) is { Foreign: null, Destroyed: false };

        // The oldest view first in the list.
        private static View FindView(Incoming In, ulong Number, string Location, ulong Bytes)
        {
            foreach (View Known in In.Views)
            {
                if (Known.Number == Number && Known.Bytes == Bytes)
                    return Known;
            }

            for (int i = 0; i < In.Views.Count && In.Views.Count >= MaxViews;)
            {
                if (In.Views[i] == In.Newest || In.Views[i].IsRead)
                {
                    i++;
                    continue;
                }

                In.Views[i].Memory.Dispose();
                In.Views.RemoveAt(i);
            }

            if (In.Views.Count >= MaxViews || GuestSharedMemory.Open(Location, Bytes) is not { } Memory)
                return null;

            View Made = new View(Number, Bytes, Memory);
            In.Views.Add(Made);
            return Made;
        }

        // At the place that CheckPlaces found.
        private bool Show(Incoming In)
        {
            if (Instance.WinHelper.GuiManager is not GuiThreadManager Gui)
                return false;

            GdiPrimitive Frame = new GdiPrimitive
            {
                Hwnd = In.Root,
                Clip = In.Clip,
                Kind = GdiPrimitiveKind.Blit,
                X1 = In.X,
                Y1 = In.Y,
                X2 = In.X + In.Width,
                Y2 = In.Y + In.Height,
                Rop = Win32kHelper.SrcCopyRop,
                SourceWidth = In.SourceWidth,
                SourceHeight = In.SourceHeight,
                Rows = In.Newest.Memory.Pointer,
                RowPitch = In.SourceWidth * PixelBytes,
            };
            return Gui.TrySubmitFrame(In.Hwnd, Frame, out In.Newest.Slot, out In.Newest.Serial);
        }

        private void EndIncoming(Incoming In)
        {
            Answer(In);
            Shown.Remove(In.Hwnd);
            Instance.WinHelper.GuiManager?.ReleaseFrameSlot(In.Hwnd);
            Win32kHelper.InvalidateSurface(Instance, Instance.WinHelper.GetWindow(In.Root), In.Clip);
            Closing.AddRange(In.Views);
            CloseViews();
        }

        private void Answer(Incoming In)
        {
            if (In.Owed == 0)
                return;

            RemoteCalls.Post(Instance, new ShownCall(In.Sender, In.Hwnd, In.Owed));
            In.Owed = 0;
        }

        // The GUI thread reads the rows of a view until its slot is consumed.
        private void CloseViews()
        {
            for (int i = Closing.Count - 1; i >= 0; i--)
            {
                if (Closing[i].IsRead)
                    continue;

                Closing[i].Memory.Dispose();
                Closing.RemoveAt(i);
            }

            CountWork();
        }

        internal void Service()
        {
            Shows.BeginTry(Instance.WakeSignal);
            CheckPlaces(false);

            foreach (Incoming In in Shown.Values)
            {
                if (In.Owed != 0 && !In.Newest.IsRead)
                    Answer(In);
            }

            CloseViews();
            Shows.EndTry(Instance);
        }

        // Heard is for a change of a foreign window, which WindowLayout does not count. The newest frame is still in its view, so its sender has nothing to do.
        internal void CheckPlaces(bool Heard)
        {
            WinSysHelper Helper = Instance.WinHelper;
            int Layout = Helper.WindowLayout;
            if (Shown.Count == 0 || !Heard && Layout == SeenLayout)
                return;

            Volatile.Write(ref SeenLayout, Layout);
            List<Incoming> Frames = new List<Incoming>(Shown.Count);
            foreach (Incoming In in Shown.Values.ToArray())
            {
                if (IsShownHere(In.Hwnd))
                    Frames.Add(In);
                else
                    EndIncoming(In);
            }

            List<(ulong Root, int X, int Y)> Before = new List<(ulong, int, int)>(Frames.Count);
            foreach (Incoming In in Frames)
            {
                Before.Add((In.Root, In.X, In.Y));
                Helper.GetSurfaceOrigin(In.Hwnd, out In.X, out In.Y, out In.Root);
                List<GdiClipRect> Area = new List<GdiClipRect>(Helper.GetWindowClip(In.Hwnd) ?? Array.Empty<GdiClipRect>());
                Win32kHelper.IntersectClip(Area, new GdiClipRect { Left = In.X, Top = In.Y, Right = In.X + In.Width, Bottom = In.Y + In.Height });
                In.Area = Area.ToArray();
            }

            for (int i = 0; i < Frames.Count; i++)
            {
                Incoming In = Frames[i];
                GdiClipRect[] Old = In.Clip;
                In.Clip = Cut(In.Hwnd, In.Root, In.Area);
                bool Same = Old.AsSpan().SequenceEqual(In.Clip);
                if (Same && Before[i] == (In.Root, In.X, In.Y))
                    continue;

                List<GdiClipRect> Uncovered = new List<GdiClipRect>(Old);
                foreach (GdiClipRect Rect in In.Clip)
                    Win32kHelper.SubtractRect(Uncovered, Rect);
                Win32kHelper.InvalidateSurface(Instance, Helper.GetWindow(Before[i].Root), Uncovered);
                if (In.Newest != null && Show(In))
                    Count(Event.Again);
            }
        }

        // The host lost the pixels of a top-level window, or of all with 0.
        internal void Redraw(ulong Root)
        {
            CheckPlaces(false);
            foreach (Incoming In in Shown.Values)
            {
                if (In.Newest != null && (Root == 0 || In.Root == Root))
                    Show(In);
            }
        }

        internal GdiClipRect[] CutFrames(WinWindow Painted, ulong Root, GdiClipRect[] Clip)
        {
            CheckPlaces(false);
            return Cut(Painted.Hwnd, Root, Clip);
        }

        // DWM draws a frame over what the windows below it paint, whatever their clip says.
        private GdiClipRect[] Cut(ulong Painted, ulong Root, GdiClipRect[] Clip)
        {
            List<GdiClipRect> Left = null;
            foreach (Incoming In in Shown.Values)
            {
                if (In.Root != Root || In.Area.Length == 0 || In.Hwnd == Painted || !Instance.WinHelper.IsWindowAbove(In.Hwnd, Painted))
                    continue;

                Left ??= Clip == null ? new List<GdiClipRect> { new GdiClipRect { Left = short.MinValue, Top = short.MinValue, Right = short.MaxValue, Bottom = short.MaxValue } }
                    : new List<GdiClipRect>(Clip);
                foreach (GdiClipRect Rect in In.Area)
                    Win32kHelper.SubtractRect(Left, Rect);
            }

            return Left?.ToArray() ?? Clip;
        }

        internal NTSTATUS FrameShown(in MemberIncarnation Sender, ulong Hwnd, long Serial)
        {
            if (Drawn.TryGetValue(Hwnd, out Outgoing Out) && Out.Root.Incarnation == Sender)
                EndFrame(Out, Serial, OnScreen: true);

            return NTSTATUS.STATUS_SUCCESS;
        }

        // The end of a member rings every doorbell, so the pump calls this after it.
        internal void ReleaseEnded()
        {
            if (Drawn.Count == 0 && Shown.Count == 0)
                return;

            HashSet<MemberIncarnation> Members = new();
            foreach (Outgoing Out in Drawn.Values)
                Members.Add(Out.Root.Incarnation);
            foreach (Incoming In in Shown.Values)
                Members.Add(In.Sender.Incarnation);

            if (!GuestSession.TryRemoveLiving(Members))
            {
                SessionPump.Rescan();
                return;
            }

            if (Members.Count == 0)
                return;

            foreach (Outgoing Out in Drawn.Values.ToArray())
            {
                if (Members.Contains(Out.Root.Incarnation))
                    EndOutgoing(Out);
            }

            foreach (Incoming In in Shown.Values.ToArray())
            {
                if (Members.Contains(In.Sender.Incarnation))
                    EndIncoming(In);
            }
        }

        internal void Release()
        {
            Ended = true;
            foreach (Outgoing Out in Drawn.Values.ToArray())
                EndOutgoing(Out);

            foreach (Incoming In in Shown.Values.ToArray())
                EndIncoming(In);
        }

        // After the GUI thread ended its reads. A view that it still reads stays mapped until the process ends.
        internal void Close() => CloseViews();

        private sealed class ShowCall : RemoteCall
        {
            private readonly ForeignFrames Frames;
            private readonly Outgoing Out;

            internal ShowCall(ForeignFrames Frames, Outgoing Out, long Serial, byte[] Input)
                : base(Out.Root, SessionOperation.ShowFrame, Out.Hwnd, (ulong)Serial, Input, 0)
            {
                // A request that was given up can still run, and then its block would be read and written.
                NoDeadline = true;
                this.Frames = Frames;
                this.Out = Out;
            }

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                if (Outcome != MailboxOutcome.Answered || Status != NTSTATUS.STATUS_SUCCESS)
                    Frames.EndFrame(Out, (long)Argument, OnScreen: false);

                return NTSTATUS.STATUS_SUCCESS;
            }
        }

        private sealed class ShownCall : RemoteCall
        {
            internal ShownCall(RemoteGuestProcess Sender, ulong Hwnd, long Serial)
                : base(Sender, SessionOperation.FrameShown, Hwnd, (ulong)Serial, Array.Empty<byte>(), 0)
            {
                NoDeadline = true;
            }

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
                => NTSTATUS.STATUS_SUCCESS;
        }
    }
}
