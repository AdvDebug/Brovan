using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Numerics;

namespace Brovan.Core.Emulation
{
    // devdocs/architecture.md, thread switches in guest ring 0. The host changes the owner of a thread under the scheduler lock. Only
    // the worker that ran a thread gives it back without the lock.
    internal sealed unsafe class GuestThreadTable
    {
        private const long ClockAgeLimitMs = 1000;
        private static readonly bool TimedParksOff = Environment.GetEnvironmentVariable("BROVAN_NO_GUEST_DEADLINES") == "1";

        private readonly BinaryEmulator _emulator;
        private readonly GuestThreadSwitch _switch;
        private readonly EmulatedThread?[] _threads;
        private readonly Stack<int> _free = new();
        private int _used;

        // Guest and host clock at one moment. The guest's cycle counter has an offset of its own.
        private sealed record ClockPair(long Cycles, long Ticks);

        private readonly double _cyclesPerTick;
        private ClockPair _clock;

        private GuestThreadTable(BinaryEmulator emulator, GuestThreadSwitch threadSwitch, ulong cyclesPerSecond)
        {
            _emulator = emulator;
            _switch = threadSwitch;
            _threads = new EmulatedThread?[threadSwitch.Places + 1];
            _cyclesPerTick = (double)cyclesPerSecond / Stopwatch.Frequency;
            _clock = ReadClock() ?? new ClockPair(0, Stopwatch.GetTimestamp());
        }

        public static GuestThreadTable? TryCreate(BinaryEmulator emulator, int places)
        {
            ulong cyclesPerSecond = emulator._emulator.TimestampCounterFrequency;
            return emulator.GuestKernel?.TryCreateThreadSwitch(emulator, places, cyclesPerSecond) is GuestThreadSwitch threadSwitch
                ? new GuestThreadTable(emulator, threadSwitch, cyclesPerSecond)
                : null;
        }

        public GuestThreadSwitch Switch => _switch;

        public bool On => _switch.On;

        public bool HasReady
        {
            get
            {
                for (int level = 0; level < GuestThreadSwitch.Levels; level++)
                {
                    if (_switch.HasEntry(level))
                        return true;
                }

                return false;
            }
        }

        public bool HasReadyAt(int level) => level < GuestThreadSwitch.Levels && _switch.HasEntry(level);

        public EmulatedThread? ThreadAt(int place) => _threads[place];

        public void Begin(bool on, bool locksToGoOn, int workers)
        {
            _switch.NoteIdle(0, 0, workers);
            _switch.NoteHostLevel(-1);
            if (on && workers <= GuestThreadSwitch.RingRoom)
                _switch.TurnOn(locksToGoOn);
        }

        // After the workers are joined, so no processor runs.
        public void End()
        {
            using RankedLock.Scope schedulerHold = _emulator.SchedulerLock.EnterScope();
            _switch.TurnOff();
            _switch.SetClockReady(false);
            _switch.ClearProcessors();
            for (int place = 1; place <= _used; place++)
            {
                if (_threads[place] is not EmulatedThread thread)
                    continue;

                TakeBack(thread);
                _emulator.ForgetGuestDeadline(thread);
                _switch.TryGiveToHost(place, GuestThreadWord.Running);
            }
        }

        private ClockPair? ReadClock()
        {
            long before = Stopwatch.GetTimestamp();
            if (!_emulator._emulator.TryReadTimestampCounter(out ulong cycles) || cycles == 0)
                return null;

            long after = Stopwatch.GetTimestamp();
            return after - before <= GuestTimestampCounter.MaxSample100ns * Stopwatch.Frequency / TimeSpan.TicksPerSecond
                ? new ClockPair((long)cycles, after) : null;
        }

        private long NowCycles()
        {
            ClockPair clock = Volatile.Read(ref _clock);
            return clock.Cycles + (long)((Stopwatch.GetTimestamp() - clock.Ticks) * _cyclesPerTick);
        }

        // A nonzero TSC can still be stopped before the first run of a virtual processor.
        public void KeepClock()
        {
            if ((_switch.DeadlinesEnabled || TimedParksOff)
                && Stopwatch.GetTimestamp() - Volatile.Read(ref _clock).Ticks <= ClockAgeLimitMs * Stopwatch.Frequency / 1000)
                return;

            ClockPair? clock = ReadClock();
            if (clock != null)
                Volatile.Write(ref _clock, clock);
            _switch.SetClockReady(clock != null && !TimedParksOff);
        }

        private long ToTicks(long cycles) => (long)(Math.Max(0, cycles) / _cyclesPerTick);

        private void TryOpenPlace(EmulatedThread thread)
        {
            if (!_emulator.Guest.TryGetSegmentBase(thread, out ulong segmentBase))
                return;

            using RankedLock.Scope schedulerHold = _emulator.SchedulerLock.EnterScope();
            if (thread.State == EmulatedThreadState.Terminated || (!_free.TryPop(out int place) && (place = NextPlace()) == 0))
                return;

            _threads[place] = thread;
            _switch.OpenPlace(place, segmentBase);
            _switch.SetAffinity(place, thread.AffinityMask);
            thread.Place = place;
            fixed (long* word = &_switch.Word(place))
                thread.GuestWord = word;
            _emulator.Guest.OnPlaceOpened(_emulator, thread);
        }

        private int NextPlace() => _used < _switch.Places ? ++_used : 0;

        public void ClosePlace(EmulatedThread thread)
        {
            using RankedLock.Scope schedulerHold = _emulator.SchedulerLock.EnterScope();
            int place = thread.Place;
            if (place == 0)
                return;

            TakeBack(thread);
            _emulator.ForgetGuestDeadline(thread);
            _switch.TryGiveToHost(place, GuestThreadWord.Running);
            _emulator.Guest.OnPlaceClosing(_emulator, thread);
            thread.GuestWord = null;
            thread.Place = 0;
            _threads[place] = null;
            _free.Push(place);
        }

        // Before the backend frees the memory of the words.
        public void Close()
        {
            for (int place = 1; place <= _used; place++)
            {
                if (_threads[place] is EmulatedThread thread)
                    ClosePlace(thread);
            }
        }

        public bool TryStart(EmulatedThread thread)
        {
            if (!_switch.On || thread.Place == 0)
                return false;

            _switch.Save(thread.Place, thread.Context);
            _switch.StandAtPick();
            return true;
        }

        public void Attach(EmulatedThread thread)
        {
            if (!_switch.On)
                return;

            if (thread.Place == 0)
                TryOpenPlace(thread);

            int place = thread.Place;
            if (place != 0)
            {
                NoteLevel(thread);
                _switch.WriteRunHistory(place, thread.LongRuns, (long)(thread.TicksSinceWait * _cyclesPerTick), NowCycles());
            }

            // In one section with the suspends and the APCs of other threads, which come before it or find the thread running.
            using RankedLock.Scope schedulerHold = _emulator.SchedulerLock.EnterScope();
            _switch.Attach(place, _emulator.WorkerIndex);
            NoteHostOnly(thread);
        }

        // Debug registers stay on a processor, and only the host delivers an APC or holds a suspended thread.
        private bool IsForHost(EmulatedThread thread) => thread.SuspendCount > 0 || _emulator.Guest.NeedsLiveRegisters(thread) || _emulator.Guest.WaitsInHost(thread)
            || (thread.Context != null && DebugRegisters.AreVisible(thread.Context.DR7));

        public void NoteHostOnly(EmulatedThread thread)
        {
            if (thread.GuestWord != null && IsForHost(thread))
                Interlocked.Or(ref *thread.GuestWord, GuestThreadWord.HostOnly);
        }

        public bool CanPark(EmulatedThread thread)
            => thread.GuestWord != null && (Volatile.Read(ref *thread.GuestWord) & GuestThreadWord.HostOnly) == 0 && !IsForHost(thread);

        public void Detach(EmulatedThread thread)
        {
            _switch.Detach(thread.Place);
        }

        public void NoteAffinity(EmulatedThread thread)
        {
            if (thread.Place != 0)
                _switch.SetAffinity(thread.Place, thread.AffinityMask);
        }

        // A priority change reaches the ring that the next wake puts the thread into.
        public void NoteLevel(EmulatedThread thread)
        {
            if (thread.GuestWord == null)
                return;

            long level = (long)Math.Min(_emulator.LevelOf(thread), GuestThreadSwitch.Levels - 1) << GuestThreadWord.LevelShift;
            ref long word = ref *thread.GuestWord;
            long seen = Volatile.Read(ref word), was;
            while ((seen & GuestThreadWord.LevelMask) != level
                && (was = Interlocked.CompareExchange(ref word, seen & ~GuestThreadWord.LevelMask | level, seen)) != seen)
                seen = was;
        }

        // A park in ring 0 is a wait as any other. Returns the ticks of the run that is not over yet.
        public long TakeCounts(EmulatedThread thread)
        {
            int place = thread.Place;
            thread.RunTicks += ToTicks(_switch.TakeRunCycles(place));
            int waits = _switch.TakeWaits(place);
            if (waits != 0)
            {
                _switch.ReadRunHistory(place, out thread.LongRuns, out long sinceWait);
                thread.TicksSinceWait = ToTicks(sinceWait);
                _emulator.NoteGuestWaits(thread, waits);
            }

            return ToTicks(NowCycles() - _switch.StartedCycles(place));
        }

        public bool Holds(EmulatedThread thread) =>
            thread.GuestWord != null && GuestThreadWord.OwnerOf(Volatile.Read(ref *thread.GuestWord)) is GuestThreadWord.Parked or GuestThreadWord.Ready;

        private void Give(EmulatedThread thread)
        {
            _emulator.ForgetGuestDeadline(thread);
            _switch.LeaveProcessor(thread.ThreadId);
            thread.HostWorker = -1;
            TakeCounts(thread);
            _switch.Load(thread.Place, thread.Context ??= new CpuContext());
            thread.State = thread.SuspendCount > 0 ? EmulatedThreadState.Suspended : EmulatedThreadState.Ready;
            _emulator.AddToWakeScan(thread);
            _emulator.PulseParkWaiters();
        }

        private long DeadlineOf(EmulatedThread thread, long word)
        {
            long interval = _switch.Interval(thread.Place);
            if (interval == 0)
                return -1;

            long filed = _emulator.GuestDeadline(thread, word);
            if (filed >= 0)
                return filed;

            ClockPair clock = Volatile.Read(ref _clock);
            long cycles = _switch.StartedCycles(thread.Place) - clock.Cycles;
            long started = clock.Ticks + (long)(cycles / _cyclesPerTick);
            return BinaryEmulator.AddInterval(_emulator.ElapsedAt(started), interval);
        }

        public void CollectDeadlines()
        {
            if (!_switch.TakePendingDeadlines())
                return;

            _emulator.SchedulerLock.AssertHeld(nameof(CollectDeadlines));
            for (int first = 0; first <= _used; first += 64)
            {
                ulong bits = _switch.TakeDeadlineBits(first);
                while (bits != 0)
                {
                    int place = first + BitOperations.TrailingZeroCount(bits);
                    bits &= bits - 1;
                    if (place > _used || _threads[place] is not EmulatedThread thread)
                        continue;

                    long word = Volatile.Read(ref *thread.GuestWord);
                    if (GuestThreadWord.OwnerOf(word) != GuestThreadWord.Parked)
                        continue;

                    long deadline = DeadlineOf(thread, word);
                    long current = Volatile.Read(ref *thread.GuestWord);
                    if (deadline >= 0 && GuestThreadWord.OwnerOf(current) == GuestThreadWord.Parked && GuestThreadWord.SamePark(current, word))
                        _emulator.FileGuestDeadline(thread, deadline, current);
                }
            }
        }

        public void Expire(EmulatedThread thread, long word, long deadline)
        {
            while (thread.GuestWord != null)
            {
                long current = Volatile.Read(ref *thread.GuestWord);
                if (GuestThreadWord.OwnerOf(current) != GuestThreadWord.Parked || !GuestThreadWord.SamePark(current, word))
                    return;
                if (TakePark(thread, current, deadline, expired: true))
                    return;
            }
        }

        private bool TakePark(EmulatedThread thread, long word, long deadline, bool expired)
        {
            if (!_switch.TryTakeWord(thread.Place, word))
                return false;

            Give(thread);
            if (thread.State != EmulatedThreadState.Suspended)
                thread.State = EmulatedThreadState.Waiting;
            _emulator.Guest.OnParkedThreadTaken(_emulator, thread, (GuestWaitClient)GuestThreadWord.ClientOf(word),
                _switch.Argument(thread.Place), deadline, expired);
            return true;
        }

        public void TakeBack(EmulatedThread thread)
        {
            _emulator.SchedulerLock.AssertHeld(nameof(TakeBack));
            while (thread.GuestWord != null)
            {
                long seen = Volatile.Read(ref *thread.GuestWord);
                switch (GuestThreadWord.OwnerOf(seen))
                {
                    case GuestThreadWord.Host:
                        return;

                    case GuestThreadWord.Parked:
                        if (TakePark(thread, seen, DeadlineOf(thread, seen), expired: false))
                            return;
                        continue;

                    case GuestThreadWord.Ready:
                        if (!_switch.TryGiveToHost(thread.Place, GuestThreadWord.Ready))
                            continue;
                        Give(thread);
                        _emulator.EnqueueReady(thread);
                        return;

                    default:
                        // A processor runs it, perhaps without the host's knowledge. From here on its next park comes to the host.
                        if (Interlocked.CompareExchange(ref *thread.GuestWord, seen | GuestThreadWord.HostOnly, seen) != seen)
                            continue;
                        thread.HostWorker = _switch.WorkerOf(GuestThreadWord.ProcessorOf(seen));
                        if (thread.State == EmulatedThreadState.Waiting && !thread.WaitActive)
                            thread.State = EmulatedThreadState.Running;
                        return;
                }
            }
        }

        public void RestoreCall(EmulatedThread thread) => _switch.RestoreCall(thread.Place, thread.Context);

        // Context has the registers of the return already.
        public void EndTakenPark(EmulatedThread thread)
        {
            if (thread.State != EmulatedThreadState.Suspended)
                thread.State = EmulatedThreadState.Ready;
            _emulator.EnqueueReady(thread);
        }

        // Set when a processor left the guest inside a switch. It can have the lock of a client, and nobody gives that back.
        public bool Failed { get; set; }

        // endWait leaves in Context what the thread goes on with.
        public void Park(EmulatedThread thread, GuestWaitClient client, ulong argument, uint callNumber, Action<EmulatedThread> endWait)
        {
            _emulator.SchedulerLock.AssertHeld(nameof(Park));
            _emulator.TakeProcessorFrom(thread);
            _switch.KeepCall(thread.Place, thread.Context, callNumber);
            endWait(thread);
            thread.NoteParkedInGuest();
            _switch.Save(thread.Place, thread.Context);
            _switch.ParkForHost(thread.Place, client, argument);
        }

        // The slice ended while the thread stood at the pick, so its area is still the whole thread.
        public void GiveBackUnstarted(EmulatedThread thread)
        {
            if (!_switch.TryGiveToHost(thread.Place, GuestThreadWord.Running))
                return;

            Give(thread);
            _emulator.EnqueueReady(thread);
        }

        // A wake by the host. When the thread is not parked for the client, the word gets the pending bit in the same exchange,
        // because the thread can park right after the look.
        public bool TryEndPark(EmulatedThread thread, GuestWaitClient client, long pending)
        {
            while (true)
            {
                long seen = Volatile.Read(ref *thread.GuestWord);
                if (GuestThreadWord.OwnerOf(seen) != GuestThreadWord.Parked || GuestThreadWord.ClientOf(seen) != (int)client)
                {
                    if (Interlocked.CompareExchange(ref *thread.GuestWord, seen | pending, seen) == seen)
                        return false;
                }
                else if (_switch.TryTakeWord(thread.Place, seen))
                {
                    Give(thread);
                    return true;
                }
            }
        }

        public bool TryTake(int level, out EmulatedThread? thread)
        {
            while (_switch.TryTakeEntry(level, out int place))
            {
                thread = _threads[place];
                if (thread == null || !_switch.TryGiveToHost(place, GuestThreadWord.Ready))
                    continue;

                Give(thread);
                if (thread.State == EmulatedThreadState.Ready)
                    return true;
            }

            thread = null;
            return false;
        }

        public bool TryStop(EmulatedThread thread)
        {
            if (thread.GuestWord == null)
                return false;

            long seen = Volatile.Read(ref *thread.GuestWord);
            if (GuestThreadWord.OwnerOf(seen) != GuestThreadWord.Running)
                return false;

            _switch.StopProcessor(GuestThreadWord.ProcessorOf(seen));
            return true;
        }

        public EmulatedThreadState StateOf(EmulatedThread thread)
        {
            if (thread.GuestWord == null || thread.State is EmulatedThreadState.Terminated or EmulatedThreadState.Suspended)
                return thread.State;

            return GuestThreadWord.OwnerOf(Volatile.Read(ref *thread.GuestWord)) switch
            {
                GuestThreadWord.Parked => EmulatedThreadState.Waiting,
                GuestThreadWord.Ready => EmulatedThreadState.Ready,
                GuestThreadWord.Running when thread.State == EmulatedThreadState.Waiting && !thread.WaitActive => EmulatedThreadState.Running,
                _ => thread.State,
            };
        }

        public long RunTicksOf(EmulatedThread thread)
        {
            using RankedLock.Scope schedulerHold = _emulator.SchedulerLock.EnterScope();
            return thread.RunTicks + (thread.Place != 0 ? ToTicks(_switch.RunCycles(thread.Place)) : 0);
        }
    }
}
