using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    internal enum GuiCommandKind : byte
    {
        None,
        RenderText,
        DeleteFont,
        GdiPrimitive,
        CreateWindow,
        WarpCursor,
        FrameDrag,
        SetCursorClip,
        SetCursor,
        EnsureTopLevel,
        BeginPresentation,
        ReleaseTopLevelHold,
        HideTopLevels,
        Shutdown,
    }

    internal struct GuiCommand
    {
        public GuiCommandKind Kind;
        public uint TextOptions;
        public uint TextColor;
        public uint BackColor;
        public bool OpaqueText;
        public ulong Hwnd;
        public IntPtr Font;
        public int X;
        public int Y;
        public int RectLeft;
        public int RectTop;
        public int RectRight;
        public int RectBottom;
        public string Text;
        public TextLayout Layout;
        public GdiClipRect[] Clip;
        public object Request;
        public GdiPrimitive Primitive;
    }

    internal sealed class CreateWindowRequest
    {
        public readonly WindowOptions Options;
        public readonly TaskCompletionSource<IWindow> Completion = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public CreateWindowRequest(WindowOptions options)
        {
            Options = options;
        }
    }

    // Pending, Applying, Applied and PendingLayered need the present lock. Host, ApplyingLayered and the flags
    // after it are GUI thread only.
    internal sealed class TopLevelEntry
    {
        public readonly ulong Window;
        public TopLevelFrame? Pending;
        public TopLevelFrame? Applying;
        public TopLevelFrame? Applied;
        public List<LayeredUpdate> PendingLayered = new();
        public List<LayeredUpdate> ApplyingLayered = new();
        public bool Queued;
        public bool Destroyed;
        public ITopLevelWindow Host;
        public bool LayeredByUpdate;
        public bool LostPixels;
        public bool CreateFailureLogged;
        public bool SurfaceFailureLogged;
        public long LastShown;

        public TopLevelEntry(ulong window)
        {
            Window = window;
        }
    }

    // The token of GenState for a guest window whose swapchain presents to the host.
    internal sealed class PresenterHold
    {
        public readonly ITopLevelWindow Host;
        public readonly ulong Root;
        public readonly ulong Window;

        // Null when the top level presents to its host window itself.
        public IPresentationSurface Surface;
        public int Count;
        public ChildSurfacePlace Place;

        private readonly TaskCompletionSource<bool> _presenting = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<bool> Presenting => _presenting.Task;

        public void SetPresenting() => _presenting.TrySetResult(true);

        public PresenterHold(ITopLevelWindow host, ulong root, ulong window)
        {
            Host = host;
            Root = root;
            Window = window;
        }

        public bool IsChild => Window != Root;

        public IntPtr NativeHandle => Surface?.NativeHandle ?? Host.NativeHandle;
    }

    internal sealed class SurfaceRequest : TaskCompletionSource<(PresenterHold Hold, IntPtr Handle)>
    {
        public readonly ulong Window;

        public SurfaceRequest(ulong window) : base(TaskCreationOptions.RunContinuationsAsynchronously)
        {
            Window = window;
        }
    }

    internal struct PresentState
    {
        public string Title;
        public int Width;
        public int Height;
        public bool Visible;
        public WindowState State;
        public bool HostGeometryStale;

        public bool Matches(in PresentState other)
        {
            return Width == other.Width
                && Height == other.Height
                && Visible == other.Visible
                && State == other.State
                && string.Equals(Title, other.Title, StringComparison.Ordinal);
        }
    }

    internal sealed class GuiThreadManager : IDisplayConnection
    {
        private const int InitializationTimeoutMilliseconds = 5000;
        private const int ShutdownTimeoutMilliseconds = 2000;
        private static readonly long DrainTicks = Stopwatch.Frequency * 8 / 1000;

        private static readonly bool TopLevelWindowsDisabled = Environment.GetEnvironmentVariable("BROVAN_NO_TOP_LEVEL_WINDOWS") == "1";

        internal static bool ServesTopLevels(bool hostAvailable) => hostAvailable && !TopLevelWindowsDisabled;

        /// <summary>
        /// The wait is armed on both the host event source and the wake object, so this only bounds how long a
        /// dropped wake can stall the loop; it is not the rate at which events are noticed.
        /// </summary>
        private const int WaitWatchdogMilliseconds = 250;

        private readonly Func<IDisplayConnection> _displayFactory;
        private readonly Thread _guiThread;
        private readonly ConcurrentQueue<GuiCommand> _commands = new();
        private readonly TaskCompletionSource<bool> _initCompletion = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _borrowedReadsEnded = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly object _presentSync = new();

        private IDisplayConnection _display;
        private IGdiRenderSupport _gdiRender;
        private ITextRenderSupport _textRender;
        private ITextMetricsSupport _textMetrics;
        private IKeyboardTranslateSupport _keyboardTranslate;
        private ITopLevelWindowHost _topLevelHost;
        private bool _layeredSupported;
        private bool _clientSurfacesSupported;

        private volatile IWindow _window;
        private volatile bool _disposed;
        private bool _running = true;

        // GUI thread only.
        private bool _inPass;
        private bool _inHostLoop;
        private long _nextHostLoopPass;

        private PresentState _pendingPresent;
        private PresentState _appliedPresent;
        private bool _hasPendingPresent;
        private bool _hasAppliedPresent;
        private int _parked;

        private readonly object _blitSync = new();
        private long _queuedBlitBytes;
        private TaskCompletionSource _blitRoom;
        private bool _blitsEnded;

        private const int MaxOwnerDepth = 16;

        public sealed class FrameSlot
        {
            internal GdiPrimitive Frame;
            internal bool HasFrame;
            internal long Submitted;
            internal bool Drawing;
            internal bool Released;
            internal long WithdrawnThrough;
            private long _consumed;

            public long Consumed => Volatile.Read(ref _consumed);

            internal void Consume(long serial) => Volatile.Write(ref _consumed, Math.Max(_consumed, serial));

            public bool HasConsumed(long serial) => serial <= Consumed;
        }

        private readonly Dictionary<ulong, FrameSlot> _frameSlots = new();
        private readonly List<FrameSlot> _pendingFrameSlots = new();
        private readonly List<(FrameSlot Slot, GdiPrimitive Frame, long Serial)> _drawingFrames = new();

        // Under _presentSync.
        private bool _drawingBorrowed;
        private bool _borrowedEnded;

        private readonly Dictionary<ulong, TopLevelEntry> _topLevels = new();
        private List<TopLevelEntry> _dirtyTopLevels = new();
        private List<TopLevelEntry> _destroyedTopLevels = new();
        private ulong[] _pendingStacking;
        private (ulong Window, bool Insists)? _pendingActivation;

        // Under the present lock. The array is made anew for each change of the keys and read without the lock, sorted by root.
        private readonly Dictionary<(ulong Root, ulong Window), int> _childPresenters = new();
        private (ulong Root, ulong Window)[] _childPresenterKeys = Array.Empty<(ulong, ulong)>();
        private bool _childPresentersRefused;

        // GUI thread only. An orphaned host window outlived its guest window and goes when its last hold does.
        private readonly Dictionary<ulong, ITopLevelWindow> _hostWindows = new();

        // GUI thread only. The first hold of a window decides how its swapchain presents until the last hold goes: a child presents
        // through a surface at its place, a top level that draws part of its frame itself through one over its client area, any
        // other to itself.
        private readonly Dictionary<ITopLevelWindow, List<PresenterHold>> _surfaceHolds = new();
        private readonly HashSet<ITopLevelWindow> _orphanedHosts = new();
        private List<TopLevelEntry> _applyingTopLevels = new();
        private List<TopLevelEntry> _applyingDestroyed = new();
        private ITopLevelWindow[] _stackScratch = Array.Empty<ITopLevelWindow>();
        private long _showClock;

        // GUI thread only.
        private readonly SortedSet<TopLevelEntry> _evictable = new(Comparer<TopLevelEntry>.Create(static (Left, Right) =>
            Left.LastShown != Right.LastShown ? Left.LastShown.CompareTo(Right.LastShown) : Left.Window.CompareTo(Right.Window)));
        private readonly Dictionary<ulong, int> _ownedHosts = new();
        private readonly BackingStorePool _stores;
        private readonly FrameStats _frames;
        internal static bool ShowFrameBadge { get; set; }

        // GUI thread only.
        private bool _overlaySupported;
        private readonly FrameBadge _badge = new();
        private ITopLevelWindow _badgeHost;
        private ITopLevelWindow _heldHost;
        private ulong _drawnWindow;
        private long _nextBadgeTicks;

        public GuiThreadManager(Func<IDisplayConnection> displayFactory, FrameStats frames)
        {
            _displayFactory = displayFactory ?? throw new ArgumentNullException(nameof(displayFactory));
            _frames = frames;
            _stores = new BackingStorePool(ReleaseHiddenStore);
            _guiThread = new Thread(GuiThreadMain)
            {
                IsBackground = true,
                Name = "BrovanGuiThread",

                // Guest CPU threads run flat out on every core, and this is the only thread that takes host
                // input or pushes a frame to the screen. At Normal it gets scheduled behind them and the whole
                // presentation path inherits their quantum as latency.
                Priority = ThreadPriority.AboveNormal,
            };
            _guiThread.Start();
        }

        public bool IsConnected => !_disposed && _display != null && _display.IsConnected;

        public IntPtr NativeHandle => _display?.NativeHandle ?? IntPtr.Zero;

        public IWindow CreateWindow(WindowOptions options)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(GuiThreadManager));

            if (!WaitForInitialization())
                return null;

            CreateWindowRequest request = new(options ?? new WindowOptions());
            Submit(new GuiCommand { Kind = GuiCommandKind.CreateWindow, Request = request });
            return WaitForGuiThread(request.Completion.Task, nameof(CreateWindow));
        }

        private static T WaitForGuiThread<T>(Task<T> task, string name)
        {
            try
            {
                if (task.Wait(InitializationTimeoutMilliseconds))
                    return task.Result;

                Utils.LogError($"[GuiThreadManager] {name} timed out");
            }
            catch (Exception ex)
            {
                Utils.LogError($"[GuiThreadManager] {name} failed: {ex.Message}");
            }

            return default;
        }

        /// <summary>
        /// Moves the host pointer to a point in the window's client area.
        /// </summary>
        public void EnqueueWarpCursor(ulong hwnd, int clientX, int clientY)
        {
            if (_disposed)
                return;

            Submit(new GuiCommand { Kind = GuiCommandKind.WarpCursor, Hwnd = hwnd, X = clientX, Y = clientY });
        }

        /// <summary>
        /// Moves or sizes the window with the pointer until the button is up. Command is an SC_MOVE or SC_SIZE with its detail.
        /// </summary>
        public void EnqueueFrameDrag(ulong hwnd, uint command)
        {
            if (_disposed)
                return;

            Submit(new GuiCommand { Kind = GuiCommandKind.FrameDrag, Hwnd = hwnd, X = (int)command });
        }

        public void EnqueueSetCursorClip(ulong hwnd, bool enabled, int clientLeft, int clientTop, int clientRight, int clientBottom)
        {
            if (_disposed)
                return;

            Submit(new GuiCommand
            {
                Kind = GuiCommandKind.SetCursorClip,
                Hwnd = hwnd,
                X = enabled ? 1 : 0,
                RectLeft = clientLeft,
                RectTop = clientTop,
                RectRight = clientRight,
                RectBottom = clientBottom,
            });
        }

        public void SetCursor(HostCursor cursor)
        {
            if (_disposed)
                return;

            Submit(new GuiCommand { Kind = GuiCommandKind.SetCursor, Request = cursor });
        }

        public void EnqueuePresent(string title, int width, int height, bool visible, WindowState state)
        {
            if (_disposed)
                return;

            PresentState present = new()
            {
                Title = title ?? string.Empty,
                Width = width,
                Height = height,
                Visible = visible,
                State = state,
                HostGeometryStale = HostEventQueue.GeometryPending,
            };

            lock (_presentSync)
            {
                if (!_hasPendingPresent && _hasAppliedPresent && _appliedPresent.Matches(present))
                    return;

                _pendingPresent = present;
                _hasPendingPresent = true;
            }

            WakeGuiThread();
        }

        public bool SupportsTopLevels => !_disposed && WaitForInitialization() && _topLevelHost != null;

        public bool SupportsLayered => SupportsTopLevels && _layeredSupported;

        public void EnqueueTopLevel(in TopLevelFrame frame)
        {
            if (_disposed)
                return;

            TopLevelFrame present = GuestDisplay.ToHost(frame);
            present.HostGeometryStale = HostEventQueue.IsGeometryPending(frame.Window, frame.MoveRevision, frame.SizeRevision);

            lock (_presentSync)
            {
                TopLevelEntry entry = GetOrAddTopLevel(frame.Window);

                if ((entry.Pending ?? entry.Applying) is TopLevelFrame pending)
                {
                    if (pending.Matches(present) && (!pending.HostGeometryStale || present.HostGeometryStale))
                        return;
                }
                else if (entry.Applied is TopLevelFrame applied && applied.Matches(present))
                {
                    return;
                }

                entry.Pending = present;
                MarkTopLevelDirty(entry);
            }

            WakeGuiThread();
        }

        public void EnqueueTopLevelDestroyed(ulong window)
        {
            if (_disposed)
                return;

            lock (_presentSync)
            {
                if (!_topLevels.Remove(window, out TopLevelEntry entry))
                    return;

                entry.Destroyed = true;
                ReturnLayered(entry.PendingLayered);
                _destroyedTopLevels.Add(entry);
            }

            WakeGuiThread();
        }

        public void EnqueueStacking(ulong[] topToBottom)
        {
            if (_disposed)
                return;

            lock (_presentSync)
                _pendingStacking = topToBottom;

            WakeGuiThread();
        }

        public void RequestActivation(ulong window, bool insists)
        {
            if (_disposed)
                return;

            lock (_presentSync)
                _pendingActivation = (window, insists);

            WakeGuiThread();
        }

        // A partial update needs the queued ones before it. An update without pixels is repeated by the next one.
        public void EnqueueLayered(ulong window, LayeredUpdate update)
        {
            if (_disposed)
            {
                ReturnLayered(update);
                return;
            }

            lock (_presentSync)
            {
                // Only a presented top-level window drains its updates.
                if (!_topLevels.TryGetValue(window, out TopLevelEntry entry))
                {
                    ReturnLayered(update);
                    return;
                }

                List<LayeredUpdate> pending = entry.PendingLayered;
                bool wholeSurface = update.Pixels != null && update.DirtyLeft == 0 && update.DirtyTop == 0
                    && update.DirtyWidth >= update.Width && update.DirtyHeight >= update.Height;

                if (wholeSurface)
                {
                    ReturnLayered(pending);
                }
                else if (pending.Count > 0 && pending[^1].Pixels == null)
                {
                    pending.RemoveAt(pending.Count - 1);
                }

                pending.Add(update);
                MarkTopLevelDirty(entry);
            }

            WakeGuiThread();
        }

        /// <summary>
        /// Blocks until the GUI thread answers.
        /// </summary>
        // A child is reserved first (TryReserveChildSurface).
        public IntPtr EnsurePresentationHandle(ulong root, ulong window, out object hold)
        {
            hold = null;
            if (!SupportsTopLevels)
                return IntPtr.Zero;

            SurfaceRequest completion = new(window);
            Submit(new GuiCommand { Kind = GuiCommandKind.EnsureTopLevel, Hwnd = root, Request = completion });
            WaitForGuiThread(completion.Task, nameof(EnsurePresentationHandle));

            // A late answer still took a hold.
            if (!completion.Task.IsCompleted)
            {
                completion.Task.ContinueWith(static (answer, state) => ((GuiThreadManager)state).ReleaseTopLevelHold(answer.Result.Hold),
                    this, TaskScheduler.Default);
                return IntPtr.Zero;
            }

            (PresenterHold taken, IntPtr handle) = completion.Task.Result;
            hold = taken;
            return handle;
        }

        public bool SupportsChildSurfaces => SupportsTopLevels && _clientSurfacesSupported;

        public ReadOnlySpan<(ulong Root, ulong Window)> ChildPresenters => Volatile.Read(ref _childPresenterKeys);

        // Comes before the frame that names the place of the child, so the surface is made there.
        public bool TryReserveChildSurface(ulong root, ulong window)
        {
            lock (_presentSync)
            {
                if (_childPresenters.TryGetValue((root, window), out int count) || _childPresenters.Count < MemoryBudget.ChildSurfaces)
                {
                    _childPresenters[(root, window)] = count + 1;
                    if (count == 0)
                        PublishChildPresenters();

                    return true;
                }

                if (_childPresentersRefused)
                    return false;

                _childPresentersRefused = true;
            }

            Utils.LogError($"[GuiThreadManager] Child window {window:X} gets no surface: {MemoryBudget.ChildSurfaces} children present already");
            return false;
        }

        private void ReleaseChildSurface(ulong root, ulong window)
        {
            lock (_presentSync)
            {
                if (!_childPresenters.TryGetValue((root, window), out int count))
                    return;

                if (count > 1)
                {
                    _childPresenters[(root, window)] = count - 1;
                    return;
                }

                _childPresenters.Remove((root, window));
                PublishChildPresenters();
            }
        }

        private void PublishChildPresenters()
        {
            (ulong Root, ulong Window)[] keys = _childPresenters.Keys.ToArray();
            Array.Sort(keys);
            Volatile.Write(ref _childPresenterKeys, keys);
        }

        // Waits for the GUI thread, because a program that presents one picture only would lose it.
        public void BeginPresentation(object hold)
        {
            if (_disposed || hold is not PresenterHold held || held.Presenting.IsCompleted)
                return;

            Submit(new GuiCommand { Kind = GuiCommandKind.BeginPresentation, Request = held });
            WaitForGuiThread(held.Presenting, nameof(BeginPresentation));
        }

        public void ReleaseTopLevelHold(object hold)
        {
            if (_disposed || hold is not PresenterHold)
                return;

            Submit(new GuiCommand { Kind = GuiCommandKind.ReleaseTopLevelHold, Request = hold });
        }

        public void HideTopLevels()
        {
            if (_disposed)
                return;

            Submit(new GuiCommand { Kind = GuiCommandKind.HideTopLevels });
        }

        private TopLevelEntry GetOrAddTopLevel(ulong window)
        {
            if (!_topLevels.TryGetValue(window, out TopLevelEntry entry))
            {
                entry = new TopLevelEntry(window);
                _topLevels.Add(window, entry);
            }

            return entry;
        }

        private void MarkTopLevelDirty(TopLevelEntry entry)
        {
            if (entry.Queued)
                return;

            entry.Queued = true;
            _dirtyTopLevels.Add(entry);
        }

        private static void ReturnLayered(List<LayeredUpdate> updates)
        {
            foreach (LayeredUpdate update in updates)
                ReturnLayered(update);

            updates.Clear();
        }

        private static void ReturnLayered(LayeredUpdate update)
        {
            if (update == null || update.Pixels == null)
                return;

            if (update.PixelsPooled)
                ArrayPool<uint>.Shared.Return(update.Pixels);

            update.Pixels = null;
        }

        public void EnqueueTextRender(ulong hwnd, IntPtr font, string text, int x, int y, int rectLeft, int rectTop, int rectRight, int rectBottom, uint options,
            uint textColor, uint backColor, bool opaque, GdiClipRect[] clip, TextLayout layout = null)
        {
            if (_disposed || string.IsNullOrEmpty(text) && (options & ITextMetricsSupport.EtoOpaque) == 0)
                return;

            Submit(new GuiCommand
            {
                Kind = GuiCommandKind.RenderText,
                Hwnd = hwnd,
                Font = font,
                Text = text,
                X = x,
                Y = y,
                RectLeft = rectLeft,
                RectTop = rectTop,
                RectRight = rectRight,
                RectBottom = rectBottom,
                TextOptions = options,
                TextColor = textColor,
                BackColor = backColor,
                OpaqueText = opaque,
                Clip = clip,
                Layout = layout,
            });
        }

        public void EnqueueGdiPrimitive(GdiPrimitive primitive)
        {
            if (_disposed)
                return;

            if (primitive.Pixels != null)
                CountBlit(BlitBytes(primitive));

            Submit(new GuiCommand { Kind = GuiCommandKind.GdiPrimitive, Primitive = primitive });
        }

        private static long BlitBytes(in GdiPrimitive primitive) => (long)primitive.SourceWidth * primitive.SourceHeight * sizeof(uint);

        // A blit that has waited goes on, so the ones of other threads cannot keep it waiting.
        public Task WaitForBlitRoom(long bytes, Task waited = null)
        {
            lock (_blitSync)
            {
                if (_blitsEnded || waited is { IsCompleted: true } || _queuedBlitBytes == 0
                    || _blitRoom == null && _queuedBlitBytes + bytes <= MemoryBudget.QueuedBlitBytes)
                {
                    return null;
                }

                return (_blitRoom ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
            }
        }

        private void CountBlit(long bytes, bool ends = false)
        {
            TaskCompletionSource room = null;
            lock (_blitSync)
            {
                _queuedBlitBytes += bytes;
                _blitsEnded |= ends;
                if (_blitsEnded || _queuedBlitBytes <= MemoryBudget.QueuedBlitBytes / 2)
                    (room, _blitRoom) = (_blitRoom, null);
            }

            if (room == null)
                return;

            room.SetResult();
            HostEventQueue.WakeSignal?.Bump();
        }

        /// <summary>
        /// Replaces the undrawn frame of the window. The manager owns the pixels whatever this returns.
        /// </summary>
        public bool TrySubmitFrame(ulong window, in GdiPrimitive frame, out FrameSlot slot, out long serial)
        {
            slot = null;
            serial = 0;
            if (_disposed || !WaitForInitialization())
            {
                ReturnPixels(frame);
                return false;
            }

            lock (_presentSync)
            {
                if (_borrowedEnded && frame.Rows != IntPtr.Zero)
                    return false;

                ref FrameSlot entry = ref CollectionsMarshal.GetValueRefOrAddDefault(_frameSlots, window, out _);
                slot = entry ??= new FrameSlot();
                if (slot.HasFrame)
                    ReturnPixels(slot.Frame);
                else
                    _pendingFrameSlots.Add(slot);

                slot.Frame = frame;
                slot.Frame.Presented = true;
                slot.HasFrame = true;
                serial = ++slot.Submitted;
            }

            _frames?.NotePresent();
            WakeGuiThread();
            return true;
        }

        public void ReleaseFrameSlot(ulong window)
        {
            // Presenters add slots under the guest kernel lock, which window destruction holds too.
            if (_frameSlots.Count == 0)
                return;

            lock (_presentSync)
            {
                if (!_frameSlots.Remove(window, out FrameSlot slot))
                    return;

                if (slot.HasFrame)
                    _pendingFrameSlots.Remove(slot);

                Release(slot);
            }

            HostEventQueue.WakeSignal?.Bump();
        }

        /// <summary>
        /// Takes back a producer's undrawn frame. Only that serial is consumed, so another producer's frame in the slot stays.
        /// True when the frame was dropped. A frame being drawn is consumed when its draw ends.
        /// </summary>
        public bool Withdraw(FrameSlot slot, long serial)
        {
            if (slot == null)
                return false;

            lock (_presentSync)
            {
                bool dropped = slot.HasFrame && slot.Submitted == serial;
                if (dropped)
                {
                    ReturnPixels(slot.Frame);
                    slot.HasFrame = false;
                    slot.Frame = default;
                    _pendingFrameSlots.Remove(slot);
                }

                if (dropped || slot.Drawing)
                    ConsumeAfterDraw(slot, serial);

                if (dropped)
                    HostEventQueue.WakeSignal?.Bump();
                return dropped;
            }
        }

        // Under _presentSync. Consumed counts every lower serial as done, so a slot that draws an older frame consumes later.
        private static void ConsumeAfterDraw(FrameSlot slot, long serial)
        {
            if (slot.Drawing)
                slot.WithdrawnThrough = Math.Max(slot.WithdrawnThrough, serial);
            else
                slot.Consume(serial);
        }

        /// <summary>
        /// Refuses further frames that name rows, drops the undrawn ones and waits for a draw of one in progress. False when
        /// that draw did not end in time, or when called on the GUI thread, which leaves its rows in use.
        /// </summary>
        public bool EndBorrowedFrames(int timeoutMilliseconds)
        {
            if (Thread.CurrentThread == _guiThread)
                return false;

            lock (_presentSync)
            {
                _borrowedEnded = true;
                for (int i = _pendingFrameSlots.Count - 1; i >= 0; i--)
                {
                    FrameSlot slot = _pendingFrameSlots[i];
                    if (slot.Frame.Rows == IntPtr.Zero)
                        continue;

                    slot.HasFrame = false;
                    slot.Frame = default;
                    _pendingFrameSlots.RemoveAt(i);
                    ConsumeAfterDraw(slot, slot.Submitted);
                }

                if (!_drawingBorrowed)
                    _borrowedReadsEnded.TrySetResult();

                long deadline = Environment.TickCount64 + timeoutMilliseconds;
                while (_drawingBorrowed)
                {
                    long remaining = deadline - Environment.TickCount64;
                    if (remaining <= 0)
                        return false;

                    Monitor.Wait(_presentSync, (int)remaining);
                }
            }

            HostEventQueue.WakeSignal?.Bump();
            return true;
        }

        // Under _presentSync. A slot whose frame is being drawn counts as consumed only once that draw ended.
        private static void Release(FrameSlot slot)
        {
            if (slot.HasFrame)
            {
                ReturnPixels(slot.Frame);
                slot.HasFrame = false;
                slot.Frame = default;
            }

            if (slot.Drawing)
                slot.Released = true;
            else
                slot.Consume(long.MaxValue);
        }

        private static void ReturnPixels(in GdiPrimitive primitive)
        {
            if (primitive.PixelsPooled)
                ArrayPool<uint>.Shared.Return(primitive.Pixels);
        }

        private void DrawPrimitive(in GdiPrimitive primitive)
        {
            try
            {
                IWindow window = ResolveWindow(primitive.Hwnd);
                if (window == null)
                    NoteLostDraw(primitive.Hwnd);

                if (window != null && _gdiRender != null)
                {
                    BackingStore store = EnsureStore(window, primitive.Hwnd);
                    if (primitive.Rows != IntPtr.Zero && !_gdiRender.DrawsRows(primitive))
                        DrawCopiedRows(window, primitive);
                    else
                        _gdiRender.ExecuteGdiPrimitive(window.NativeHandle, primitive);

                    store?.Record(primitive);
                }
            }
            finally
            {
                ReturnPixels(primitive);
            }
        }

        private void DrawCopiedRows(IWindow window, in GdiPrimitive primitive)
        {
            FrameRows.Count(FrameRows.Event.GuiConversion);
            GdiPrimitive copied = BlitRows.WithOwnPixels(primitive);
            try
            {
                _gdiRender.ExecuteGdiPrimitive(window.NativeHandle, copied);
            }
            finally
            {
                ReturnPixels(copied);
            }
        }

        private bool DrawFrames()
        {
            // HasWork checks again under the lock before the thread parks.
            if (_pendingFrameSlots.Count == 0)
                return false;

            lock (_presentSync)
            {
                foreach (FrameSlot slot in _pendingFrameSlots)
                {
                    _drawingBorrowed |= slot.Frame.Rows != IntPtr.Zero;
                    _drawingFrames.Add((slot, slot.Frame, slot.Submitted));
                    slot.HasFrame = false;
                    slot.Frame = default;
                    slot.Drawing = true;
                }

                _pendingFrameSlots.Clear();
            }

            Span<(FrameSlot Slot, GdiPrimitive Frame, long Serial)> drawing = CollectionsMarshal.AsSpan(_drawingFrames);
            try
            {
                foreach (ref readonly (FrameSlot Slot, GdiPrimitive Frame, long Serial) entry in drawing)
                {
                    DrawPrimitive(in entry.Frame);
                    _drawnWindow = entry.Frame.Hwnd;
                }
            }
            finally
            {
                lock (_presentSync)
                {
                    foreach (ref readonly (FrameSlot Slot, GdiPrimitive Frame, long Serial) entry in drawing)
                    {
                        entry.Slot.Drawing = false;
                        entry.Slot.Consume(entry.Slot.Released ? long.MaxValue : Math.Max(entry.Serial, entry.Slot.WithdrawnThrough));
                    }

                    _drawingBorrowed = false;
                    if (_borrowedEnded)
                    {
                        _borrowedReadsEnded.TrySetResult();
                        Monitor.PulseAll(_presentSync);
                    }
                }

                _drawingFrames.Clear();
                HostEventQueue.WakeSignal?.Bump();
            }

            return true;
        }

        private int UpdateFrameBadge()
        {
            const int RefreshMilliseconds = 250;
            const int Margin = 8;

            FrameStats frames = _frames;
            if (!_overlaySupported || !ShowFrameBadge || frames == null)
                return WaitWatchdogMilliseconds;

            long now = Stopwatch.GetTimestamp();
            if (now < _nextBadgeTicks)
                return (int)Math.Clamp((_nextBadgeTicks - now) * 1000 / Stopwatch.Frequency, 1, RefreshMilliseconds);

            _nextBadgeTicks = now + Stopwatch.Frequency * RefreshMilliseconds / 1000;

            ulong window = _drawnWindow;
            if (_heldHost != null)
            {
                foreach (KeyValuePair<ulong, ITopLevelWindow> mapped in _hostWindows)
                {
                    if (mapped.Value == _heldHost)
                    {
                        window = mapped.Key;
                        break;
                    }
                }
            }

            ITopLevelWindow host = null;
            int x = Margin;
            int y = Margin;
            if (window != 0 && _hostWindows.TryGetValue(window, out host))
            {
                lock (_presentSync)
                {
                    if (_topLevels.TryGetValue(window, out TopLevelEntry entry) && entry.Applied is TopLevelFrame applied)
                    {
                        x += applied.GuestInsetLeft;
                        y += applied.GuestInsetTop;
                    }
                }
            }

            if (host != _badgeHost)
            {
                if (_badgeHost != null)
                    RunHostCall(_badgeHost, static previous => previous.HideOverlay());
                _badgeHost = host;
            }

            if (host == null)
                return RefreshMilliseconds;

            _badge.Render(frames, Math.Max(1, (int)((HostDisplayMetrics.SystemDpi + 48) / 96)));
            try
            {
                host.ShowOverlay(x, y, _badge.Pixels, _badge.Width, _badge.Height);
            }
            catch (Exception ex)
            {
                Utils.LogError($"[GuiThreadManager] Frame badge failed: {ex.Message}");
            }

            return RefreshMilliseconds;
        }

        // A window that gets its host window later asks the guest to draw again.
        private void NoteLostDraw(ulong hwnd)
        {
            lock (_presentSync)
            {
                if (_topLevels.TryGetValue(hwnd, out TopLevelEntry entry) && entry.Host == null)
                    entry.LostPixels = true;
            }
        }

        private BackingStore EnsureStore(IWindow window, ulong hwnd)
        {
            if (_topLevelHost == null || window is not IBackingStoreTarget target)
                return null;

            BackingStore store = target.Store ?? CreateStore(window, target, hwnd);
            if (store == null)
                target.HasUnstoredPixels = true;

            return store;
        }

        private BackingStore CreateStore(IWindow window, IBackingStoreTarget target, ulong hwnd)
        {
            if (!_stores.Enabled || _stores.Refusing || !window.Visible)
                return null;

            // An UpdateLayeredWindow surface keeps its pixels in the host window.
            lock (_presentSync)
            {
                if (_topLevels.TryGetValue(hwnd, out TopLevelEntry entry) && entry.LayeredByUpdate)
                    return null;
            }

            if (!target.TryGetStoreSize(out int width, out int height) || width <= 0 || height <= 0)
                return null;

            bool held = window is ITopLevelWindow host && PresentsToItself(host);
            BackingStore store = BackingStore.TryCreate(_stores, target, width, height, held);
            if (store == null)
                return null;

            if (held || target.HasUnstoredPixels)
                HostEventQueue.MarkRepaint(hwnd);

            target.HasUnstoredPixels = false;
            return store;
        }

        private bool ReleaseHiddenStore(IBackingStoreTarget keep)
        {
            foreach (TopLevelEntry entry in _evictable)
            {
                if (entry.Host is IBackingStoreTarget target && target != keep && target.Store is BackingStore store)
                {
                    store.Release();
                    return true;
                }
            }

            return false;
        }

        public bool TryTranslateKey(uint virtualKey, uint scanCode, ReadOnlySpan<byte> keyState, Span<char> output, out int count)
        {
            count = 0;

            if (_disposed || !WaitForInitialization())
                return false;

            IKeyboardTranslateSupport support = _keyboardTranslate;
            if (support == null)
                return false;

            count = support.TranslateKey(virtualKey, scanCode, keyState, output);
            return true;
        }

        public bool MeasureText(IntPtr font, string text, out int width, out int height)
        {
            width = 0;
            height = 0;

            if (_disposed || !WaitForInitialization())
                return false;

            ITextMetricsSupport support = _textMetrics;
            return support != null && support.MeasureText(font, text ?? string.Empty, out width, out height);
        }

        public bool GetTextMetrics(IntPtr font, out TextMetricsData metrics)
        {
            metrics = default;

            if (_disposed || !WaitForInitialization())
                return false;

            ITextMetricsSupport support = _textMetrics;
            return support != null && support.GetTextMetrics(font, out metrics);
        }

        public bool RasterizeText(IntPtr font, string text, Span<uint> pixels, int width, int height,
            int x, int y, uint textColor, uint backColor, bool opaque, uint options)
        {
            if (_disposed || !WaitForInitialization())
                return false;

            ITextMetricsSupport support = _textMetrics;
            return support != null && support.RasterizeText(font, text ?? string.Empty, pixels, width, height,
                x, y, textColor, backColor, opaque, options);
        }

        public bool RasterizeText(IntPtr font, string text, TextLayout layout, Span<uint> pixels, int width, int height,
            int x, int y, uint textColor, uint backColor, bool opaque, uint options)
        {
            if (_disposed || !WaitForInitialization())
                return false;

            ITextMetricsSupport support = _textMetrics;
            return support != null && support.RasterizeText(font, text ?? string.Empty, layout, pixels, width, height,
                x, y, textColor, backColor, opaque, options);
        }

        public IntPtr CreateFont(in FontDescription description)
        {
            if (_disposed || !WaitForInitialization())
                return IntPtr.Zero;

            ITextMetricsSupport support = _textMetrics;
            return support == null ? IntPtr.Zero : support.CreateFont(description);
        }

        public IntPtr CreateScaledFont(IntPtr font, in DcMapping mapping)
        {
            if (_disposed || !WaitForInitialization())
                return IntPtr.Zero;

            ITextMetricsSupport support = _textMetrics;
            return support == null ? IntPtr.Zero : support.CreateScaledFont(font, mapping);
        }

        public IReadOnlyList<FontFamilyData> EnumerateFontFamilies(string faceName, byte charSet)
        {
            if (_disposed || !WaitForInitialization())
                return Array.Empty<FontFamilyData>();

            ITextMetricsSupport support = _textMetrics;
            return support == null ? Array.Empty<FontFamilyData>() : support.EnumerateFontFamilies(faceName, charSet);
        }

        // Use the backend within one call and never store it.
        public bool TryGetRealizedFonts(out ITextMetricsSupport support)
        {
            support = null;
            if (_disposed || !WaitForInitialization())
                return false;

            ITextMetricsSupport text = _textMetrics;
            if (text == null || !text.HasRealizedFontFacts)
                return false;

            support = text;
            return true;
        }

        // Queued text draws may still use this font.
        public void DeleteFont(IntPtr font)
        {
            if (_disposed || font == IntPtr.Zero)
                return;

            Submit(new GuiCommand { Kind = GuiCommandKind.DeleteFont, Font = font });
        }

        public void PumpEvents()
        {
        }

        public void WaitForEvents(int timeoutMilliseconds)
        {
        }

        public void Wake()
        {
            WakeGuiThread();
        }

        // Counters only. The GUI thread may still be counting.
        public void ReportStats() => _stores.ReportStats();

        public void Dispose()
        {
            if (_disposed)
                return;

            _disposed = true;
            CountBlit(0, ends: true);

            TaskCompletionSource<bool> completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            Submit(new GuiCommand { Kind = GuiCommandKind.Shutdown, Request = completion });

            try
            {
                completion.Task.Wait(ShutdownTimeoutMilliseconds);
            }
            catch
            {
            }

            try
            {
                _guiThread.Join(ShutdownTimeoutMilliseconds);
            }
            catch
            {
            }

            lock (_presentSync)
            {
                foreach (FrameSlot slot in _frameSlots.Values)
                    Release(slot);

                _pendingFrameSlots.Clear();
                _frameSlots.Clear();
            }
        }

        private void Submit(in GuiCommand command)
        {
            _commands.Enqueue(command);
            WakeGuiThread();
        }

        /// <summary>
        /// Pairs with the park sequence in <see cref="GuiThreadMain"/>: the producer publishes work before it
        /// reads the park flag and the GUI thread publishes the flag before it rechecks for work, so whichever
        /// side loses the race still sees the other's store and the wake cannot be dropped.
        /// </summary>
        private void WakeGuiThread()
        {
            if (Interlocked.CompareExchange(ref _parked, 0, 1) == 1)
                _display?.Wake();
        }

        private bool WaitForInitialization()
        {
            Task<bool> initialization = _initCompletion.Task;
            if (!initialization.IsCompleted && !initialization.Wait(InitializationTimeoutMilliseconds))
            {
                Utils.LogError("[GuiThreadManager] Display initialization timed out");
                return false;
            }

            return _display != null;
        }

        private bool HasWork()
        {
            if (!_commands.IsEmpty)
                return true;

            lock (_presentSync)
                return _hasPendingPresent || _pendingFrameSlots.Count != 0 || HasPendingTopLevels();
        }

        private bool HasPendingTopLevels()
        {
            return _dirtyTopLevels.Count != 0 || _destroyedTopLevels.Count != 0 || _pendingStacking != null || _pendingActivation.HasValue;
        }

        // Completes once borrowed frames have ended and no draw reads rows.
        internal Task BorrowedReadsEnded => _borrowedReadsEnded.Task;

        private void GuiThreadMain()
        {
            try
            {
                _display = _displayFactory();
                _gdiRender = _display as IGdiRenderSupport;
                _textRender = _display as ITextRenderSupport;
                _textMetrics = _display as ITextMetricsSupport;
                _keyboardTranslate = _display as IKeyboardTranslateSupport;

                if (_display is ITopLevelWindowHost topLevelHost && ServesTopLevels(topLevelHost.TopLevelsAvailable))
                {
                    _topLevelHost = topLevelHost;
                    _layeredSupported = topLevelHost.SupportsLayered;
                    _clientSurfacesSupported = topLevelHost.SupportsClientSurfaces;
                    _overlaySupported = topLevelHost.SupportsOverlay;
                    topLevelHost.UseTopLevels();
                }
            }
            catch (Exception ex)
            {
                Utils.LogError($"[GuiThreadManager] Failed to create display: {ex.Message}");
                CountBlit(0, ends: true);
                _initCompletion.SetResult(false);
                return;
            }

            _display.ServeHostLoops(RunHostLoopPass);
            _initCompletion.SetResult(true);

            while (_running)
            {
                try
                {
                    bool worked = RunPass(out int wait);
                    _display.PumpEvents();

                    if (worked || !_running)
                        continue;

                    Interlocked.Exchange(ref _parked, 1);
                    if (!HasWork())
                        _display.WaitForEvents(wait);

                    Interlocked.Exchange(ref _parked, 0);
                }
                catch (Exception ex)
                {
                    Utils.LogError($"[GuiThreadManager] GUI thread error: {ex.Message}");
                }
            }
        }

        private bool RunPass(out int wait)
        {
            _inPass = true;
            try
            {
                bool worked = ApplyPendingPresent();
                worked |= ApplyPendingTopLevels();

                bool framesWait;
                lock (_presentSync)
                    framesWait = _pendingFrameSlots.Count != 0;

                worked |= DrainCommands(framesWait ? _commands.Count : 0);

                // A frame covers what was queued before it, so one that comes during the drain can have to wait for the next pass.
                if (framesWait || _commands.IsEmpty)
                    worked |= DrawFrames();
                _stores.Flush();
                wait = UpdateFrameBadge();
                return worked;
            }
            finally
            {
                _inPass = false;
            }
        }

        private bool RunHostLoopPass()
        {
            if (_inPass || !_running)
                return false;

            // The host takes a wake before its input, so the input gets as much time as the passes.
            if (Stopwatch.GetTimestamp() < _nextHostLoopPass)
                return true;

            Interlocked.Exchange(ref _parked, 0);
            _inHostLoop = true;
            try
            {
                RunPass(out _);
            }
            catch (Exception ex)
            {
                Utils.LogError($"[GuiThreadManager] GUI thread error: {ex.Message}");
            }
            finally
            {
                _inHostLoop = false;
                _nextHostLoopPass = Stopwatch.GetTimestamp() + DrainTicks;
            }

            Interlocked.Exchange(ref _parked, 1);
            if (!_running || !HasWork())
                return false;

            Interlocked.Exchange(ref _parked, 0);
            return true;
        }

        private bool DrainCommands(int least)
        {
            bool executed = false;
            long end = Stopwatch.GetTimestamp() + DrainTicks;

            // What is drawn shows after the drain, and host input is taken then.
            while (_running && _commands.TryDequeue(out GuiCommand command))
            {
                Execute(in command);
                executed = true;
                if (--least <= 0 && Stopwatch.GetTimestamp() >= end)
                    break;
            }

            return executed;
        }

        private void Execute(in GuiCommand command)
        {
            IWindow window;

            switch (command.Kind)
            {
                case GuiCommandKind.GdiPrimitive:
                    try
                    {
                        DrawPrimitive(in command.Primitive);
                    }
                    finally
                    {
                        if (command.Primitive.Pixels != null)
                            CountBlit(-BlitBytes(command.Primitive));
                    }

                    return;

                case GuiCommandKind.RenderText:
                    window = ResolveWindow(command.Hwnd);
                    if (window == null)
                        NoteLostDraw(command.Hwnd);

                    if (window != null && _textRender != null)
                    {
                        BackingStore store = EnsureStore(window, command.Hwnd);
                        GdiClipRect rect = new GdiClipRect { Left = command.RectLeft, Top = command.RectTop, Right = command.RectRight, Bottom = command.RectBottom };
                        if (command.Layout != null)
                        {
                            _textRender.RenderText(window.NativeHandle, command.Font, command.Text, command.Layout, command.X, command.Y, rect,
                                command.TextOptions, command.TextColor, command.BackColor, command.OpaqueText, command.Clip);
                            store?.RecordText(command.Layout.Box, rect, command.TextOptions, command.Clip);
                            return;
                        }

                        _textRender.RenderText(
                            window.NativeHandle,
                            command.Hwnd,
                            command.Font,
                            command.Text,
                            command.X,
                            command.Y,
                            command.RectLeft,
                            command.RectTop,
                            command.RectRight,
                            command.RectBottom,
                            command.TextOptions,
                            command.TextColor,
                            command.BackColor,
                            command.OpaqueText,
                            command.Clip);

                        store?.RecordText(_textMetrics, command.Font, command.Text, command.X, command.Y, rect, command.TextOptions, command.Clip);
                    }

                    return;

                case GuiCommandKind.DeleteFont:
                    _textMetrics?.DeleteFont(command.Font);
                    return;

                case GuiCommandKind.CreateWindow:
                    ExecuteCreateWindow((CreateWindowRequest)command.Request);
                    return;

                case GuiCommandKind.WarpCursor:
                    ResolveWindow(command.Hwnd)?.WarpCursor(command.X, command.Y);
                    return;

                case GuiCommandKind.FrameDrag:
                    (ResolveWindow(command.Hwnd) as ITopLevelWindow)?.BeginFrameDrag((uint)command.X);
                    return;

                case GuiCommandKind.SetCursorClip:
                {
                    // The host clip is global, so no other window may keep one to apply again.
                    IWindow target = ResolveWindow(command.Hwnd);
                    foreach (ITopLevelWindow TopLevel in _hostWindows.Values)
                    {
                        if (TopLevel != target)
                            TopLevel.SetCursorClip(false, 0, 0, 0, 0);
                    }

                    target?.SetCursorClip(command.X != 0, command.RectLeft, command.RectTop, command.RectRight, command.RectBottom);
                    return;
                }

                case GuiCommandKind.SetCursor:
                    _display?.SetCursor((HostCursor)command.Request);
                    return;

                case GuiCommandKind.EnsureTopLevel:
                {
                    ApplyPendingTopLevels();
                    ITopLevelWindow host = EnsureHostWindow(command.Hwnd, 0);
                    SurfaceRequest request = (SurfaceRequest)command.Request;
                    PresenterHold hold = host != null ? TakeHold(host, command.Hwnd, request.Window) : null;
                    if (hold == null && request.Window != command.Hwnd)
                        ReleaseChildSurface(command.Hwnd, request.Window);

                    // Read after the hold began, because ReservePresentation can replace the host's native window.
                    request.SetResult((hold, hold?.NativeHandle ?? IntPtr.Zero));
                    return;
                }

                case GuiCommandKind.BeginPresentation:
                    BeginHoldPresentation((PresenterHold)command.Request);
                    return;

                case GuiCommandKind.ReleaseTopLevelHold:
                    ReleaseHold((PresenterHold)command.Request);
                    return;

                case GuiCommandKind.HideTopLevels:
                    foreach (ITopLevelWindow TopLevel in _hostWindows.Values)
                        TopLevel.SetShown(false);
                    return;

                case GuiCommandKind.Shutdown:
                    ExecuteShutdown((TaskCompletionSource<bool>)command.Request, _window);
                    return;
            }
        }

        private IWindow ResolveWindow(ulong hwnd)
        {
            if (_topLevelHost == null)
                return _window;

            if (_hostWindows.TryGetValue(hwnd, out ITopLevelWindow window))
                return window;

            if (ApplyPendingTopLevels() && _hostWindows.TryGetValue(hwnd, out window))
                return window;

            return null;
        }

        private bool ApplyPendingTopLevels()
        {
            ulong[] stacking;
            (ulong Window, bool Insists)? activation;

            lock (_presentSync)
            {
                if (!HasPendingTopLevels())
                    return false;

                (_dirtyTopLevels, _applyingTopLevels) = (_applyingTopLevels, _dirtyTopLevels);
                (_destroyedTopLevels, _applyingDestroyed) = (_applyingDestroyed, _destroyedTopLevels);
                stacking = _pendingStacking;
                _pendingStacking = null;
                activation = _pendingActivation;
                _pendingActivation = null;
            }

            // Owner changes first. DestroyWindow also destroys owned windows.
            for (int i = 0; i < _applyingTopLevels.Count; i++)
                ApplyTopLevel(_applyingTopLevels[i]);

            _applyingTopLevels.Clear();

            for (int i = 0; i < _applyingDestroyed.Count; i++)
                DestroyHostWindow(_applyingDestroyed[i]);

            _applyingDestroyed.Clear();

            if (stacking != null)
                Restack(stacking);

            if (activation is { } target && _hostWindows.TryGetValue(target.Window, out ITopLevelWindow active))
                RunHostCall((active, target.Insists), static request => request.active.Activate(request.Insists));

            return true;
        }

        private void ApplyTopLevel(TopLevelEntry entry)
        {
            TopLevelFrame frame;
            List<LayeredUpdate> layered;

            lock (_presentSync)
            {
                entry.Queued = false;
                if (entry.Destroyed)
                    return;

                TopLevelFrame? next = entry.Pending ?? entry.Applied;
                entry.Pending = null;

                if (next == null)
                    return;

                frame = next.Value;

                if (entry.Host == null && !frame.Visible)
                {
                    entry.Applied = frame;
                    return;
                }

                entry.Applying = frame;
                (entry.PendingLayered, entry.ApplyingLayered) = (entry.ApplyingLayered, entry.PendingLayered);
                layered = entry.ApplyingLayered;
            }

            // A host window keeps the DPI awareness it was made with. One that a swapchain presents to, or that shows pixels only the
            // guest has, stays as it is.
            if (entry.Host != null && HostDisplayMetrics.VirtualizesUnawareWindows && entry.Host.DpiAwareness != frame.DpiAwareness
                && !entry.LayeredByUpdate && !_surfaceHolds.ContainsKey(entry.Host))
            {
                // The next pass shows the new window first.
                if (entry.Host.IsForeground)
                    RequestActivation(entry.Window, true);

                entry.LostPixels = true;
                DestroyHostWindow(entry);
            }

            if (entry.Host == null && CreateHostWindow(entry, frame, 0) == null)
            {
                ReturnLayered(layered);
                lock (_presentSync)
                    entry.Applying = null;

                return;
            }

            TopLevelFrame baseline;
            lock (_presentSync)
                baseline = entry.Applied.GetValueOrDefault();

            // An owner created below may evict, and this window is not a candidate while it changes.
            _evictable.Remove(entry);

            TopLevelFrame record = frame;
            ITopLevelWindow host = entry.Host;

            try
            {
                if (!string.Equals(baseline.Title, frame.Title, StringComparison.Ordinal))
                    host.Title = frame.Title;

                bool frameChanged = baseline.Style != frame.Style || baseline.GuestStyle != frame.GuestStyle || baseline.ExStyle != frame.ExStyle;
                if (frameChanged)
                    host.SetFrame(frame.Style, frame.GuestStyle, frame.ExStyle);

                if (baseline.Enabled != frame.Enabled)
                    host.SetEnabled(frame.Enabled);

                if (!baseline.HasShapeOf(frame))
                {
                    if (GuestDisplay.Scaled)
                        host.SetShape(GuestDisplay.ToHost(frame.Shape, frame.ShapeX, frame.ShapeY), 0, 0);
                    else
                        host.SetShape(frame.Shape, frame.ShapeX, frame.ShapeY);
                }

                if (baseline.Owner != frame.Owner)
                    host.SetOwner(frame.Owner != 0 ? EnsureHostWindow(frame.Owner, 1) : null);

                if (_layeredSupported && frame.LayeredByAttributes && (!baseline.LayeredByAttributes || frameChanged
                    || baseline.LayeredFlags != frame.LayeredFlags || baseline.LayeredColorKey != frame.LayeredColorKey
                    || baseline.LayeredAlpha != frame.LayeredAlpha))
                {
                    host.SetLayeredAttributes(frame.LayeredColorKey, frame.LayeredAlpha, frame.LayeredFlags);
                }

                // The host picks the rectangle of a maximized window, unless the program placed it after that.
                bool placed = frame.State != WindowState.Maximized || frame.PlaceRevision != frame.StateRevision;

                if (frame.HostGeometryStale)
                {
                    record.PlaceRevision = baseline.PlaceRevision;
                    record.StateRevision = baseline.StateRevision;
                    record.State = baseline.State;
                    record.ClientX = baseline.ClientX;
                    record.ClientY = baseline.ClientY;
                    record.ClientWidth = baseline.ClientWidth;
                    record.ClientHeight = baseline.ClientHeight;
                    record.GuestInsetLeft = baseline.GuestInsetLeft;
                    record.GuestInsetTop = baseline.GuestInsetTop;
                    record.GuestInsetRight = baseline.GuestInsetRight;
                    record.GuestInsetBottom = baseline.GuestInsetBottom;
                }
                else
                {
                    bool stateAsked = baseline.StateRevision != frame.StateRevision || !_inHostLoop && baseline.State != frame.State;
                    if (stateAsked)
                    {
                        HostEventQueue.BeginAnswer(entry.Window, ShowRevision(frame));
                        host.State = frame.State;
                    }

                    // A place the guest did not ask for is one the host reported, and the user has moved the window on since.
                    if ((placed || !stateAsked) && (frameChanged || baseline.PlaceRevision != frame.PlaceRevision
                        || !_inHostLoop && (baseline.ContentX != frame.ContentX || baseline.ContentY != frame.ContentY
                            || baseline.ContentWidth != frame.ContentWidth || baseline.ContentHeight != frame.ContentHeight)))
                    {
                        HostEventQueue.BeginAnswer(entry.Window, frame.PlaceRevision);
                        host.SetClientBounds(frame.ContentX, frame.ContentY, frame.ContentWidth, frame.ContentHeight);
                        ResizeStore(host);
                    }
                }

                if (FindHold(host, entry.Window)?.Surface is IPresentationSurface surface
                    && (baseline.GuestInsetLeft != record.GuestInsetLeft || baseline.GuestInsetTop != record.GuestInsetTop
                        || baseline.ClientWidth != record.ClientWidth || baseline.ClientHeight != record.ClientHeight))
                {
                    surface.SetBounds(record.GuestInsetLeft, record.GuestInsetTop, record.ClientWidth, record.ClientHeight);
                }

                PlaceChildSurfaces(host, frame);

                if (baseline.Visible != frame.Visible)
                {
                    HostEventQueue.BeginAnswer(entry.Window, ShowRevision(record));
                    host.SetShown(frame.Visible);
                    if (frame.Visible && frame.State == WindowState.Maximized && placed && !frame.HostGeometryStale)
                    {
                        HostEventQueue.BeginAnswer(entry.Window, frame.PlaceRevision);
                        host.SetClientBounds(frame.ContentX, frame.ContentY, frame.ContentWidth, frame.ContentHeight);
                    }
                }

                if (frame.Visible && (!baseline.Visible || baseline.ContentWidth != frame.ContentWidth || baseline.ContentHeight != frame.ContentHeight))
                    _stores.AllowRetry();

                if ((frame.ExStyle & Win32kHelper.WindowExStyleLayered) == 0)
                    entry.LayeredByUpdate = false;

                foreach (LayeredUpdate update in layered)
                {
                    if (!entry.LayeredByUpdate)
                        (host as IBackingStoreTarget)?.Store?.Release();

                    entry.LayeredByUpdate = true;
                    host.UpdateLayered(update);
                }
            }
            catch (Exception ex)
            {
                Utils.LogError($"[GuiThreadManager] Top-level window {entry.Window:X} update failed: {ex.Message}");
            }
            finally
            {
                HostEventQueue.EndAnswer();
                ReturnLayered(layered);
            }

            lock (_presentSync)
            {
                MoveOwnedHost(entry.Applied?.Owner ?? 0, record.Owner);
                entry.Applied = record;
                entry.Applying = null;
            }

            if (record.Visible)
                entry.LastShown = ++_showClock;
            else if (!entry.LayeredByUpdate)
                _evictable.Add(entry);
        }

        // What the host makes of a state answers the change of the state, and of a normal window its last placement.
        private static uint ShowRevision(in TopLevelFrame frame) => frame.State == WindowState.Normal ? frame.PlaceRevision : frame.StateRevision;

        private void MoveOwnedHost(ulong from, ulong to)
        {
            if (from == to)
                return;

            if (from != 0)
            {
                ref int count = ref CollectionsMarshal.GetValueRefOrNullRef(_ownedHosts, from);
                if (!Unsafe.IsNullRef(ref count) && --count == 0)
                    _ownedHosts.Remove(from);
            }

            if (to != 0)
                CollectionsMarshal.GetValueRefOrAddDefault(_ownedHosts, to, out _)++;
        }

        // An owned host window needs a host owner to stay above it.
        private ITopLevelWindow EnsureHostWindow(ulong window, int depth)
        {
            if (_hostWindows.TryGetValue(window, out ITopLevelWindow existing))
                return existing;

            if (depth > MaxOwnerDepth)
                return null;

            TopLevelEntry entry;
            TopLevelFrame frame;
            lock (_presentSync)
            {
                if (!_topLevels.TryGetValue(window, out entry) || (entry.Applied ?? entry.Pending) is not TopLevelFrame current)
                    return null;

                frame = current;
            }

            return entry.Host ?? CreateHostWindow(entry, frame, depth);
        }

        // TryCreateTopLevel makes the window hidden and normal. The rest of the frame is applied as a change.
        private ITopLevelWindow CreateHostWindow(TopLevelEntry entry, in TopLevelFrame frame, int depth)
        {
            ITopLevelWindow owner = frame.Owner != 0 ? EnsureHostWindow(frame.Owner, depth + 1) : null;

            ITopLevelWindow host = null;
            string failure = "the host refused it";
            try
            {
                if (_hostWindows.Count + _orphanedHosts.Count >= MemoryBudget.HostTopLevels && !TryEvictHostWindow(frame.Owner))
                    failure = "the host window budget is used up";
                else
                {
                    // The place of a window that is maximized or minimized next is not its answer.
                    HostEventQueue.BeginAnswer(entry.Window, frame.State == WindowState.Normal ? frame.PlaceRevision : frame.StateRevision - 1);
                    _topLevelHost.TryCreateTopLevel(frame, owner, out host);
                }
            }
            catch (Exception ex)
            {
                failure = ex.Message;
            }
            finally
            {
                HostEventQueue.EndAnswer();
            }

            if (host == null)
            {
                if (!entry.CreateFailureLogged)
                {
                    entry.CreateFailureLogged = true;
                    Utils.LogError($"[GuiThreadManager] Top-level window {entry.Window:X} has no host window: {failure}");
                }

                return null;
            }

            if (entry.LostPixels)
            {
                entry.LostPixels = false;
                HostEventQueue.MarkRepaint(entry.Window);
            }

            TopLevelFrame created = frame;
            created.Visible = false;
            created.State = WindowState.Normal;
            created.Shape = null;
            created.LayeredByAttributes = false;
            created.LayeredFlags = 0;
            created.LayeredColorKey = 0;
            created.LayeredAlpha = 0;
            created.HostGeometryStale = false;

            entry.Host = host;
            _hostWindows[entry.Window] = host;

            lock (_presentSync)
            {
                MoveOwnedHost(0, created.Owner);
                entry.Applied = created;
            }

            if (!entry.LayeredByUpdate)
                _evictable.Add(entry);

            return host;
        }

        private void DestroyHostWindow(TopLevelEntry entry)
        {
            ITopLevelWindow host = entry.Host;
            if (host == null)
                return;

            entry.Host = null;
            _evictable.Remove(entry);
            if (host == _badgeHost)
            {
                _badgeHost = null;
                RunHostCall(host, static window => window.HideOverlay());
            }
            if (_hostWindows.TryGetValue(entry.Window, out ITopLevelWindow mapped) && mapped == host)
                _hostWindows.Remove(entry.Window);

            // The host destroys owned windows with their owner, so windows that still name it are released first.
            List<ITopLevelWindow> owned = null;
            lock (_presentSync)
            {
                MoveOwnedHost(entry.Applied?.Owner ?? 0, 0);
                foreach (TopLevelEntry candidate in _topLevels.Values)
                {
                    if (candidate.Host == null || candidate.Applied is not TopLevelFrame applied || applied.Owner != entry.Window)
                        continue;

                    MoveOwnedHost(entry.Window, 0);
                    applied.Owner = 0;
                    candidate.Applied = applied;
                    (owned ??= new List<ITopLevelWindow>()).Add(candidate.Host);
                }
            }

            if (owned != null)
            {
                foreach (ITopLevelWindow ownedWindow in owned)
                    RunHostCall(ownedWindow, static window => window.SetOwner(null));
            }

            // A guest swapchain may still present to this window, and destroying it faults the host driver.
            // The host destroys owned windows with their owner, so it keeps no owner either.
            if (_surfaceHolds.ContainsKey(host))
            {
                ReleaseStore(host);
                _orphanedHosts.Add(host);
                RunHostCall(host, static window =>
                {
                    window.SetOwner(null);
                    window.SetShown(false);
                });
                return;
            }

            DisposeHost(host);
        }

        private static void ReleaseStore(ITopLevelWindow host) => (host as IBackingStoreTarget)?.Store?.Release();

        private static void ResizeStore(ITopLevelWindow host)
        {
            if (host is IBackingStoreTarget target && target.Store is BackingStore store && target.TryGetStoreSize(out int width, out int height))
                store.Resize(width, height);
        }

        private void DisposeHost(ITopLevelWindow host)
        {
            if (_surfaceHolds.TryGetValue(host, out List<PresenterHold> holds))
            {
                foreach (PresenterHold hold in holds)
                    DisposeSurface(hold);
            }

            ReleaseStore(host);
            RunHostCall(host, static window => window.Dispose());
        }

        private static void DisposeSurface(PresenterHold hold)
        {
            if (hold.Surface != null)
                RunHostCall(hold.Surface, static surface => surface.Dispose());
        }

        private PresenterHold FindHold(ITopLevelWindow host, ulong window)
        {
            if (_surfaceHolds.TryGetValue(host, out List<PresenterHold> holds))
            {
                foreach (PresenterHold hold in holds)
                {
                    if (hold.Window == window)
                        return hold;
                }
            }

            return null;
        }

        private bool PresentsToItself(ITopLevelWindow host)
        {
            if (_surfaceHolds.TryGetValue(host, out List<PresenterHold> holds))
            {
                foreach (PresenterHold hold in holds)
                {
                    if (hold.Surface == null && hold.Presenting.IsCompleted)
                        return true;
                }
            }

            return false;
        }

        private PresenterHold TakeHold(ITopLevelWindow host, ulong root, ulong window)
        {
            PresenterHold hold = FindHold(host, window);
            if (hold == null)
            {
                hold = new PresenterHold(host, root, window);
                if (!TryBeginHold(hold))
                    return null;

                if (!_surfaceHolds.TryGetValue(host, out List<PresenterHold> holds))
                    _surfaceHolds.Add(host, holds = new List<PresenterHold>(1));

                StackHold(holds, hold);
            }

            hold.Count++;
            _heldHost = host;
            return hold;
        }

        // The host puts a new window below or above its siblings, by its own rule. A child has to lie over the window it is in.
        private static void StackHold(List<PresenterHold> holds, PresenterHold hold)
        {
            int index = holds.Count;
            while (index > 0 && holds[index - 1].Place.Depth > hold.Place.Depth)
                index--;

            holds.Insert(index, hold);
            for (; index < holds.Count; index++)
            {
                if (holds[index].Surface != null)
                    RunHostCall(holds[index].Surface, static surface => surface.Raise());
            }
        }

        private bool TryBeginHold(PresenterHold hold)
        {
            ITopLevelWindow host = hold.Host;
            TopLevelFrame frame = default;
            bool layeredByUpdate = false;
            TopLevelEntry entry;
            lock (_presentSync)
            {
                if (_topLevels.TryGetValue(hold.Root, out entry) && entry.Applied is TopLevelFrame applied)
                {
                    frame = applied;
                    layeredByUpdate = entry.LayeredByUpdate;
                }
            }

            if (hold.IsChild)
            {
                frame.TryGetPlace(hold.Window, out ChildSurfacePlace place);
                if (!TryCreateSurface(entry, host, place.X, place.Y, place.Width, place.Height, out hold.Surface))
                    return false;

                place.Visible ??= Array.Empty<GdiClipRect>();
                hold.Place = place;
                return true;
            }

            bool guestFrame = frame.GuestInsetLeft != 0 || frame.GuestInsetTop != 0 || frame.GuestInsetRight != 0 || frame.GuestInsetBottom != 0;
            if (_clientSurfacesSupported && guestFrame && !layeredByUpdate && (frame.ExStyle & Win32kHelper.WindowExStyleLayered) == 0
                && TryCreateSurface(entry, host, frame.GuestInsetLeft, frame.GuestInsetTop, frame.ClientWidth, frame.ClientHeight, out hold.Surface))
            {
                return true;
            }

            RunHostCall(host, static window => window.ReservePresentation());
            return true;
        }

        private void BeginHoldPresentation(PresenterHold hold)
        {
            if (hold.Presenting.IsCompleted)
                return;

            if (hold.IsChild)
            {
                ShowChildSurface(hold);
            }
            else if (hold.Surface != null)
            {
                RunHostCall(hold, static shown => shown.Surface.SetRegion(null, 0, 0));
            }
            else
            {
                if (hold.Host is IBackingStoreTarget target)
                {
                    target.Store?.BeginHold();
                    target.HasUnstoredPixels = true;
                }

                RunHostCall(hold.Host, static window => window.BeginPresentation());
            }

            hold.SetPresenting();
        }

        private void PlaceChildSurfaces(ITopLevelWindow host, in TopLevelFrame frame)
        {
            if (!_surfaceHolds.TryGetValue(host, out List<PresenterHold> holds))
                return;

            bool restack = false;
            foreach (PresenterHold hold in holds)
            {
                if (!hold.IsChild)
                    continue;

                ChildSurfacePlace old = hold.Place;
                if (!frame.TryGetPlace(hold.Window, out ChildSurfacePlace place))
                {
                    // It went to another root or was destroyed.
                    place = old;
                    place.Visible = Array.Empty<GdiClipRect>();
                }

                if (place.Visible == null || place.Matches(old))
                    continue;

                hold.Place = place;
                restack |= place.Depth != old.Depth;
                if (!place.HasBoundsOf(old))
                    RunHostCall(hold, static moved => moved.Surface.SetBounds(moved.Place.X, moved.Place.Y, moved.Place.Width, moved.Place.Height));

                if (hold.Presenting.IsCompleted)
                    ShowChildSurface(hold);
            }

            if (restack)
            {
                PresenterHold[] all = holds.ToArray();
                holds.Clear();
                foreach (PresenterHold hold in all)
                    StackHold(holds, hold);
            }
        }

        private static void ShowChildSurface(PresenterHold hold)
        {
            GdiClipRect[] visible = hold.Place.Visible;
            bool whole = visible.Length == 1 && visible[0].Left == hold.Place.X && visible[0].Top == hold.Place.Y
                && visible[0].Right == hold.Place.X + hold.Place.Width && visible[0].Bottom == hold.Place.Y + hold.Place.Height;
            RunHostCall(hold, whole ? static shown => shown.Surface.SetRegion(null, 0, 0)
                : static shown => shown.Surface.SetRegion(shown.Place.Visible, -shown.Place.X, -shown.Place.Y));
        }

        private static bool TryCreateSurface(TopLevelEntry entry, ITopLevelWindow host, int x, int y, int width, int height, out IPresentationSurface surface)
        {
            string failure = "the host refused it";
            try
            {
                if (host.TryCreateClientSurface(x, y, width, height, out surface))
                    return true;
            }
            catch (Exception ex)
            {
                failure = ex.Message;
            }

            surface = null;
            if (!entry.SurfaceFailureLogged)
            {
                entry.SurfaceFailureLogged = true;
                Utils.LogError($"[GuiThreadManager] Top-level window {entry.Window:X} has no surface for a part of it: {failure}");
            }

            return false;
        }

        private void ReleaseHold(PresenterHold hold)
        {
            ITopLevelWindow host = hold.Host;
            if (hold.IsChild)
                ReleaseChildSurface(hold.Root, hold.Window);

            if (!_surfaceHolds.TryGetValue(host, out List<PresenterHold> holds) || --hold.Count > 0)
                return;

            holds.Remove(hold);
            if (hold.Surface != null)
            {
                DisposeSurface(hold);
            }
            else
            {
                if (hold.Presenting.IsCompleted)
                    (host as IBackingStoreTarget)?.Store?.EndHold();
                RunHostCall(host, static window => window.EndPresentation());
            }

            if (holds.Count != 0)
                return;

            _surfaceHolds.Remove(host);
            if (_heldHost == host)
            {
                _heldHost = null;
                foreach (ITopLevelWindow other in _surfaceHolds.Keys)
                    _heldHost = other;
            }

            if (_orphanedHosts.Remove(host))
                DisposeHost(host);
        }

        // A window made layered by an update keeps its pixels only in its host window, so it is never evicted.
        private bool TryEvictHostWindow(ulong keep)
        {
            TopLevelEntry victim = null;
            foreach (TopLevelEntry entry in _evictable)
            {
                if (entry.Window != keep && !_ownedHosts.ContainsKey(entry.Window) && !_surfaceHolds.ContainsKey(entry.Host))
                {
                    victim = entry;
                    break;
                }
            }

            if (victim == null)
                return false;

            DestroyHostWindow(victim);
            victim.LostPixels = true;
            return true;
        }

        private void Restack(ulong[] topToBottom)
        {
            if (_stackScratch.Length < topToBottom.Length)
                _stackScratch = new ITopLevelWindow[topToBottom.Length];

            int count = 0;
            for (int i = 0; i < topToBottom.Length; i++)
            {
                if (_hostWindows.TryGetValue(topToBottom[i], out ITopLevelWindow window))
                    _stackScratch[count++] = window;
            }

            try
            {
                _topLevelHost.Restack(_stackScratch.AsSpan(0, count));
            }
            catch (Exception ex)
            {
                Utils.LogError($"[GuiThreadManager] Restack failed: {ex.Message}");
            }

            Array.Clear(_stackScratch, 0, count);
        }

        private static void RunHostCall<T>(T window, Action<T> call)
        {
            try
            {
                call(window);
            }
            catch (Exception ex)
            {
                Utils.LogError($"[GuiThreadManager] Top-level window call failed: {ex.Message}");
            }
        }

        private void ExecuteCreateWindow(CreateWindowRequest request)
        {
            try
            {
                IWindow window = _display.CreateWindow(request.Options);
                if (window != null)
                    _window = window;

                request.Completion.SetResult(window);
            }
            catch (Exception ex)
            {
                request.Completion.SetException(ex);
            }
        }

        private void ExecuteShutdown(TaskCompletionSource<bool> completion, IWindow window)
        {
            _running = false;
            _badgeHost = null;

            try
            {
                foreach (ITopLevelWindow host in _hostWindows.Values)
                    DisposeHost(host);

                foreach (ITopLevelWindow host in _orphanedHosts)
                    DisposeHost(host);

                _hostWindows.Clear();
                _orphanedHosts.Clear();
                _surfaceHolds.Clear();
                _evictable.Clear();
                _ownedHosts.Clear();
                _stores.ReportStats();

                window?.Dispose();
                _display?.Dispose();
                completion.SetResult(true);
            }
            catch (Exception ex)
            {
                completion.SetException(ex);
            }
        }

        private bool ApplyPendingPresent()
        {
            PresentState present;
            PresentState applied;
            bool hasApplied;
            lock (_presentSync)
            {
                if (!_hasPendingPresent)
                    return false;

                present = _pendingPresent;
                applied = _appliedPresent;
                hasApplied = _hasAppliedPresent;
                _hasPendingPresent = false;
            }

            IWindow window = _window;
            if (window == null)
                return false;

            if (!hasApplied || !string.Equals(applied.Title, present.Title, StringComparison.Ordinal))
                window.Title = present.Title;

            if ((!hasApplied || applied.Visible != present.Visible) && window.Visible != present.Visible)
                window.Visible = present.Visible;

            // A present built before the guest read the queued host resize describes the previous frame.
            if (present.HostGeometryStale)
            {
                present.State = hasApplied ? applied.State : window.State;
                present.Width = hasApplied ? applied.Width : window.Width;
                present.Height = hasApplied ? applied.Height : window.Height;
            }
            else
            {
                if ((!hasApplied || applied.State != present.State) && window.State != present.State)
                    window.State = present.State;

                if (present.State == WindowState.Normal)
                {
                    if (present.Width > 0 && (!hasApplied || applied.Width != present.Width) && window.Width != present.Width)
                        window.Width = present.Width;

                    if (present.Height > 0 && (!hasApplied || applied.Height != present.Height) && window.Height != present.Height)
                        window.Height = present.Height;
                }
            }

            lock (_presentSync)
            {
                _appliedPresent = present;
                _hasAppliedPresent = true;
            }

            return true;
        }
    }
}
