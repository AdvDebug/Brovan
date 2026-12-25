using System.Collections.Concurrent;
using System.Text;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal enum DeliveryWait
    {
        Delivered,
        Expired,
    }

    internal sealed class PulseCount
    {
        private readonly object _sync = new();
        private long _count;

        internal long Current => Interlocked.Read(ref _count);

        internal void Pulse()
        {
            lock (_sync)
            {
                _count++;
                Monitor.PulseAll(_sync);
            }
        }

        internal void WakeWaiters()
        {
            lock (_sync)
                Monitor.PulseAll(_sync);
        }

        internal bool WaitPast(long Seen, int Milliseconds, CancellationToken Cancel)
        {
            lock (_sync)
            {
                if (_count == Seen && !Cancel.IsCancellationRequested)
                    Monitor.Wait(_sync, Milliseconds);

                return _count != Seen && !Cancel.IsCancellationRequested;
            }
        }
    }

    internal static unsafe class SessionPump
    {
        private const string FileName = "doorbells.bin";

        // One cache line per member, so two doorbells never share a line.
        private const int DoorbellStride = 64;

        private const int SleepingOffset = 4;

        internal const int AnySlot = -1;
        internal const int BackstopMilliseconds = 1000;
        private const int StopJoinMilliseconds = 500;

        private static readonly bool WakeDisabled = Environment.GetEnvironmentVariable("BROVAN_NO_SESSION_WAKE") == "1";

        private static readonly object Sync = new();

        // Taken inside Sync and not held over a call to the host while the guest runs, because a reader can hold SchedulerLock.
        private static readonly object BellGate = new();
        private static SessionMapping _doorbells;
        private static bool _unavailable;
        private static bool _closed;

        private static uint _seenDoorbell;
        private static bool _rescan;
        private static long _servedMembers;
        private static WakeSignal _wake;

        private static string? _wakeName;
        private static CrossProcessWake? _ownWake;
        private static readonly CrossProcessWake?[] _peerWakes = new CrossProcessWake?[GuestSession.SlotCount];
        private static Thread? _listener;
        private static int _listenerSlot = -1;
        private static volatile bool _stopListener;
        private static volatile bool _ringFailed;
        private static volatile bool _listenFailed;

        // Write these logs after releasing Sync.
        private static readonly ConcurrentQueue<string> DeferredLogs = new();

        private static readonly PulseCount _deliveries = new();
        internal static readonly PulseCount WatcherCalls = new();

        // Ring only after the work is published. Any thread may ring, also one that does not hold KernelLock.
        internal static void Ring(int Slot)
        {
            if ((uint)Slot >= GuestSession.SlotCount)
                return;

            bool Own = Slot == GuestSession.OwnSlot;
            int Outcome = WakeStats.None;
            lock (Sync)
            {
                if (TryOpen())
                {
                    Interlocked.Increment(ref *(int*)Doorbell(Slot));
                    if (!Own)
                        Outcome = Volatile.Read(ref *(uint*)(Doorbell(Slot) + SleepingOffset)) == 1 ? WakeLocked(Slot) : WakeStats.NoSleeper;
                }
            }

            AfterLock(Outcome);

            // The listener ignores local rings. Deliver them on the ringing thread.
            if (Own)
                Deliver();
        }

        internal static void Run(BinaryEmulator Instance)
        {
            int Slot = GuestSession.OwnSlot;
            if (Slot < 0)
                return;

            Volatile.Write(ref _wake, Instance.WakeSignal);
            long Members = GuestSession.MemberChanges;

            lock (BellGate)
            {
                // Without its doorbell the member still serves every pass what other processes leave for it.
                if (_doorbells != null)
                {
                    uint Value = Volatile.Read(ref *(uint*)Doorbell(Slot));
                    if (!_rescan && Value == _seenDoorbell && Members == Volatile.Read(ref _servedMembers))
                        return;

                    _seenDoorbell = Value;
                }
                else if (!_unavailable)
                {
                    return;
                }
            }

            bool Again = _rescan;
            _rescan = false;

            if (SharedObjectHome.HandoverPending && !SharedObjectHome.TryClaim(Instance))
                Rescan();

            RemoteProcessRequests.Drain(Instance);

            // Both look for members that ended.
            if (Again || Members != Volatile.Read(ref _servedMembers) || !CanWait(AnySlot))
            {
                Volatile.Write(ref _servedMembers, Members);
                Instance.WinHelper?.Taken.ReleaseEnded(Instance);
                Instance.WinHelper?.ForeignWindows.ReleaseEnded(Instance);
                Instance.WinHelper?.ForeignFrames.ReleaseEnded();
                Instance.WinHelper?.ClearEndedUserHandles();
            }

            AlpcMessaging.DrainRemote(Instance);
            Instance.WinHelper?.Consoles?.Hear(Instance);
            RPC.Ports.RpcssPortHandler.Advance();
            Instance.WinHelper?.Clipboard?.Hear();
            Instance.WinHelper?.HearForegroundWindow();
            Instance.WinHelper?.HearRelatives();
        }

        // A member without a doorbell serves every pass.
        internal static int DelayMs
        {
            get
            {
                int Slot = GuestSession.OwnSlot;
                if (Slot < 0)
                    return HostWorkDelay.Quiet;

                lock (BellGate)
                {
                    if (_doorbells == null)
                        return _unavailable ? HostWorkDelay.Due : HostWorkDelay.Tick;

                    if (_rescan || Volatile.Read(ref *(uint*)Doorbell(Slot)) != _seenDoorbell
                        || GuestSession.MemberChanges != Volatile.Read(ref _servedMembers))
                        return HostWorkDelay.Due;
                }

                return CanWait(AnySlot) ? HostWorkDelay.Quiet : HostWorkDelay.Tick;
            }
        }

        internal static void RingAll()
        {
            for (int Slot = 0; Slot < GuestSession.SlotCount; Slot++)
                Ring(Slot);
        }

        // Only for a consumer that runs on the scheduler pass. Any other thread rings the slot of this process instead.
        internal static void Rescan() => _rescan = true;

        internal static long Deliveries => _deliveries.Current;

        internal static bool RingFailed => _ringFailed;

        internal static void PulseDeliveries() => _deliveries.Pulse();

        private static void PulseAll()
        {
            _deliveries.Pulse();
            WatcherCalls.Pulse();
        }

        internal static DeliveryWait WaitForDelivery(long Seen, int Ringer, bool Contended, long Deadline, int CapMilliseconds, int PollMilliseconds,
            CancellationToken Cancel)
            => WaitFor(_deliveries, Seen, Ringer, Contended, Deadline, CapMilliseconds, PollMilliseconds, Cancel);

        // Only Delivered lets the caller skip a check.
        internal static DeliveryWait WaitFor(PulseCount Pulses, long Seen, int Ringer, bool Contended, long Deadline, int CapMilliseconds, int PollMilliseconds,
            CancellationToken Cancel)
        {
            long Left = Deadline - Environment.TickCount64;
            if (Left <= 0)
                return DeliveryWait.Expired;

            if (Contended || !CanWait(Ringer))
            {
                int Poll = (int)Math.Min(Left, PollMilliseconds);
                if (Cancel.CanBeCanceled)
                    Cancel.WaitHandle.WaitOne(Poll);
                else
                    Thread.Sleep(Poll);

                return DeliveryWait.Expired;
            }

            int Limit = (int)Math.Min(Left, Math.Min(CapMilliseconds, BackstopMilliseconds));
            using (Cancel.CanBeCanceled ? Cancel.Register(Pulses.WakeWaiters) : default)
                return Pulses.WaitPast(Seen, Limit, Cancel) ? DeliveryWait.Delivered : DeliveryWait.Expired;
        }

        internal static bool CanWait(int Ringer)
        {
            if (Volatile.Read(ref _listener) == null || _listenFailed || _stopListener)
                return false;

            return GuestSession.CanWake(Ringer);
        }

        internal static void Bind(string SessionName)
        {
            if (!CrossProcessWake.IsSupported)
                return;

            lock (Sync)
                _wakeName ??= SessionName + "_Doorbell";
        }

        internal static void StartListener()
        {
            int Slot = GuestSession.OwnSlot;
            if (WakeDisabled || Slot < 0)
                return;

            lock (Sync)
            {
                if (_listener != null || _wakeName == null || !TryOpen())
                    return;

                CrossProcessWake? Own = CrossProcessWake.Create(_wakeName + Slot, (uint*)Doorbell(Slot), out string? Error);
                if (Own == null)
                {
                    _listenFailed = true;
                    DeferredLogs.Enqueue($"[SessionPump] Cannot create the doorbell wake, so this process polls the session: {Error}");
                }
                else
                {
                    _ownWake = Own;
                    _listenerSlot = Slot;

                    uint Delivered = Volatile.Read(ref *(uint*)Doorbell(Slot));

                    // Refresh the view before publishing the listener. Waiters can block as soon as it is visible.
                    GuestSession.Observe();

                    Thread Listener = new Thread(() => Listen(Doorbell(Slot), Delivered))
                    {
                        IsBackground = true,
                        Name = "BrovanSessionWake",
                    };

                    try
                    {
                        Listener.Start();
                        Volatile.Write(ref _listener, Listener);
                    }
                    catch (Exception Failure) when (Failure is ThreadStartException or OutOfMemoryException)
                    {
                        Own.Dispose();
                        _ownWake = null;
                        _listenFailed = true;
                        DeferredLogs.Enqueue($"[SessionPump] Cannot start the doorbell listener, so this process polls the session: {Failure.Message}");
                    }
                }
            }

            AfterLock(_listenFailed ? WakeStats.Fallbacks : WakeStats.None);
        }

        // If the listener fails to stop, keep its slot, mapping and wake object alive.
        internal static bool StopListener()
        {
            Thread? Listener;
            lock (Sync)
            {
                Listener = _listener;
                if (Listener == null)
                    return true;

                _stopListener = true;
                if (_doorbells != null)
                {
                    Interlocked.Increment(ref *(int*)Doorbell(_listenerSlot));
                    _ownWake?.Wake(out _);
                }
            }

            PulseAll();
            if (Listener.Join(StopJoinMilliseconds))
            {
                Volatile.Write(ref _listener, null);
                WakeStats.Flush();
                return true;
            }

            Utils.LogError("[SessionPump] The doorbell listener did not stop, so this process keeps its session slot.");
            return false;
        }

        // Caller holds the session lock.
        internal static bool Reset(int Slot)
        {
            lock (Sync)
            {
                bool Opened = TryOpen();
                if (Opened)
                {
                    Volatile.Write(ref *(uint*)Doorbell(Slot), 0);
                    ClearSleepingLocked(Slot);
                }

                lock (BellGate)
                {
                    _seenDoorbell = 0;
                    _rescan = false;
                }

                return Opened;
            }
        }

        // Caller holds the session lock.
        internal static void ForgetSlot(int Slot)
        {
            if ((uint)Slot >= GuestSession.SlotCount)
                return;

            lock (Sync)
            {
                if (TryOpen())
                    ClearSleepingLocked(Slot);
            }
        }

        internal static void Close()
        {
            lock (Sync)
            {
                if (Volatile.Read(ref _listener) != null)
                    return;

                _ownWake?.Dispose();
                _ownWake = null;
                for (int Slot = 0; Slot < _peerWakes.Length; Slot++)
                {
                    _peerWakes[Slot]?.Dispose();
                    _peerWakes[Slot] = null;
                }

                lock (BellGate)
                {
                    _doorbells?.Dispose();
                    _doorbells = null;
                }

                _closed = true;
            }
        }

        private static void Listen(byte* Line, uint Delivered)
        {
            uint* Bell = (uint*)Line;
            int* Sleeping = (int*)(Line + SleepingOffset);

            GuestSession.Observe();
            Deliver();

            while (!_stopListener && !_listenFailed)
            {
                uint Value = Volatile.Read(ref *Bell);
                if (Value != Delivered)
                {
                    Delivered = Value;
                    GuestSession.Observe();
                    Deliver();
                    WakeStats.Count(WakeStats.Deliveries);
                    continue;
                }

                // Set Sleeping before checking the bell. The ringer checks Sleeping after incrementing the bell.
                Interlocked.Exchange(ref *Sleeping, 1);
                if (Volatile.Read(ref *Bell) == Delivered && !_stopListener)
                {
                    CrossProcessWakeResult Result = _ownWake!.Wait(Delivered, BackstopMilliseconds, out string? Error);
                    if (Result == CrossProcessWakeResult.Failed)
                    {
                        Volatile.Write(ref *Sleeping, 0);
                        _listenFailed = true;
                        PulseAll();
                        WakeStats.Count(WakeStats.Fallbacks);
                        Utils.LogError($"[SessionPump] The doorbell wait failed, so this process polls the session: {Error}");
                        break;
                    }

                    if (Result == CrossProcessWakeResult.TimedOut)
                    {
                        WakeStats.Count(WakeStats.Timeouts);
                        if (GuestSession.Observe())
                            Deliver();
                    }
                }

                Volatile.Write(ref *Sleeping, 0);
            }

            Volatile.Write(ref *Sleeping, 0);
        }

        internal static void Deliver()
        {
            Volatile.Read(ref _wake)?.Bump();
            PulseDeliveries();
        }

        private static int WakeLocked(int Slot)
        {
            if (_wakeName == null || _ringFailed)
                return WakeStats.None;

            CrossProcessWake? Peer = _peerWakes[Slot];
            if (Peer == null)
            {
                Peer = CrossProcessWake.Open(_wakeName + Slot, (uint*)Doorbell(Slot), out bool Gone, out string? Error);
                if (Peer == null)
                {
                    // On Windows the event can disappear when the peer exits.
                    if (Gone)
                        return WakeStats.PeerGone;

                    RingFailedLocked(Error);
                    return WakeStats.Fallbacks;
                }

                _peerWakes[Slot] = Peer;
            }

            if (Peer.Wake(out string? WakeError))
                return WakeStats.Wakes;

            RingFailedLocked(WakeError);
            return WakeStats.Fallbacks;
        }

        private static void RingFailedLocked(string? Error)
        {
            if (_ringFailed)
                return;

            _ringFailed = true;
            DeferredLogs.Enqueue($"[SessionPump] A doorbell wake failed, so this process's rings stop waking other processes: {Error}");
            PulseAll();
        }

        private static void AfterLock(int Outcome)
        {
            if (Outcome != WakeStats.None)
                WakeStats.Count(Outcome);

            while (DeferredLogs.TryDequeue(out string? Message))
                Utils.LogError(Message);
        }

        private static void ClearSleepingLocked(int Slot) => Volatile.Write(ref *(uint*)(Doorbell(Slot) + SleepingOffset), 0);

        private static byte* Doorbell(int Slot) => _doorbells.Base + (long)Slot * DoorbellStride;

        private static bool TryOpen()
        {
            if (_doorbells != null)
                return true;

            if (_unavailable || _closed)
                return false;

            SessionMapping? Opened = SessionMapping.OpenFile(Path.Combine(GuestSession.Directory, FileName), FileMode.OpenOrCreate,
                (long)GuestSession.SlotCount * DoorbellStride);
            lock (BellGate)
            {
                _doorbells = Opened;
                _unavailable = Opened == null;
            }

            return Opened != null;
        }

        private static class WakeStats
        {
            internal const int None = -1;
            internal const int Wakes = 0;
            internal const int NoSleeper = 1;
            internal const int Deliveries = 2;
            internal const int Timeouts = 3;
            internal const int PeerGone = 4;
            internal const int Fallbacks = 5;

            private static readonly string[] Names = { "wakes", "no-sleeper", "deliveries", "timeouts", "peer-gone", "fallbacks" };
            private static readonly PeriodicStats Log = new PeriodicStats("BROVAN_SESSION_WAKE_STATS", "Session wake:", Describe);
            private static readonly long[] Counts = new long[Names.Length];

            internal static void Flush()
            {
                if (!Log.Enabled)
                    return;

                lock (Counts)
                    Log.Report();
            }

            internal static void Count(int Index)
            {
                if (!Log.Enabled)
                    return;

                lock (Counts)
                {
                    Counts[Index]++;
                    Log.Tick();
                }
            }

            private static void Describe(StringBuilder Builder)
            {
                for (int i = 0; i < Counts.Length; i++)
                    Builder.Append(' ').Append(Names[i]).Append('=').Append(Counts[i]);
            }
        }
    }
}
