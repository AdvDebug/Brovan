using System;
using System.Diagnostics;
using System.Runtime.Intrinsics.X86;
using System.Threading;
using Iced.Intel;
using static Iced.Intel.AssemblerRegisters;

namespace Brovan.Core.Emulation
{
    // Guest ring 0 changes it too while a thread has the place, so every change is a compare and exchange then.
    internal static class GuestThreadWord
    {
        public const long OwnerMask = 3;
        public const long Host = 0;
        public const long Running = 1;
        public const long Parked = 2;
        public const long Ready = 3;

        // NT keeps one pending alert for each thread, whatever the thread waits for.
        public const long Alert = 1L << 2;
        public const long HostOnly = 1L << 3;
        public const long RunsLong = 1L << 4;

        public const int ClientShift = 5;
        public const long ClientMask = 7L << ClientShift;
        public const int LevelShift = 8;
        public const long LevelMask = 0xFFL << LevelShift;
        public const int ProcessorShift = 16;
        public const long ProcessorMask = 0x7FFFL << ProcessorShift;

        public const int RunsAWhileShift = 31;

        // The park number moves with every park and every new use of the place, so a wake ends only the park it was meant for.
        public const int ParkShift = 32;

        public static bool SamePark(long a, long b) => (a ^ b) >> ParkShift == 0;

        public static long OwnerOf(long word) => word & OwnerMask;

        public static int ProcessorOf(long word) => (int)((word & ProcessorMask) >> ProcessorShift);

        public static int ClientOf(long word) => (int)((word & ClientMask) >> ClientShift);
    }

    public enum GuestWaitClient
    {
        None,
        Alerts,
        Objects,
        Delay,
    }

    internal enum GuestRunEnd
    {
        Ordinary,

        // Stopped inside a switch. The processor enters again until the switch is complete.
        RunOn,

        // It stands at the pick with a thread to start. The registers are not the thread's.
        AtPick,
        CallServed,
        NoThread,

        // The thread at the pick has ended, and its worker still has to finish the end.
        ThreadEnded,
    }

    internal interface IGuestThreadHost
    {
        // On the worker of the processor and before any handler. place is 0 when the processor has no thread.
        GuestRunEnd ProcessorSwitched(GuestProcessor processor, int place, bool atPick);

        // The scheduler's rule for a thread that is worth a worker of its own.
        long LongRunTicks { get; }

        int LongRunsNeeded { get; }

        void WakeWorkers(int count);

        void SwitchFailed(string reason);
    }

    internal interface IGuestSwitchBackend
    {
        bool CanSwitchThreads { get; }

        ProcessorPool Pool { get; }

        // FS of an x86 guest, whose base is in the descriptor table of the processor, and that descriptor with base 0.
        ushort UserSegmentSelector { get; }

        ulong UserSegmentDescriptor { get; }

        // The processor goes on with entered, or with no thread when it is 0, and left keeps no processor.
        void MoveProcessor(GuestProcessor processor, uint left, uint entered);

        void LeaveProcessor(uint threadId);

        // The next run starts at address in ring 0. arrived is true when the last run ended there and only the host's own
        // register cache changed since.
        void StandAtPick(GuestProcessor processor, ulong address, bool arrived);
    }

    // devdocs/architecture.md, thread switches in guest ring 0.
    internal sealed unsafe class GuestThreadSwitch
    {
        private const int AreaSize = 0x1000;
        private const int AreaShift = 12;

        // Save area. The general registers have the order of GuestSyscallStub.
        private const int FrameAt = 0x80;
        private const int SegmentBaseAt = 0xA8;
        private const int ArgumentAt = 0xB0;
        private const int LinkAt = 0xB8;
        private const int CallAt = 0xC0;
        private const int VectorsAt = 0x100;
        private const int WordAt = 0x800;
        private const int StartedAt = 0x840;
        private const int RunCyclesAt = 0x848;
        private const int CyclesSinceWaitAt = 0x850;
        private const int LastWakeAt = 0x858;
        private const int LongRunsAt = 0x860;
        private const int ParksSoonAt = 0x861;
        private const int WaitsAt = 0x864;
        private const int AffinityAt = 0x868;
        private const int IntervalAt = 0x870;

        // Processor record, in the spill page behind the counters of the calls.
        private const int RecordAt = 0x800;
        private const int ProcessorNumberAt = GuestSyscallStub.ProcessorNumberSlot * 8 - RecordAt;
        private const int OwnNumberAt = ProcessorNumberAt + 8;
        private const int ThreadAt = 0x00;
        private const int StopAtPickAt = 0x08;
        private const int HostTurnsAt = 0x0C;
        private const int RunningWordAt = 0x10;
        private const int UntakenWakeAt = 0x18;
        private const int ParksAt = 0x20;
        private const int SwitchesAt = 0x28;
        private const int NobodyAt = 0x30;
        private const int ForHostAt = 0x38;
        private const int WakesAt = 0x40;
        private const int WakesLeftAt = 0x48;
        private const int LongWokenAt = 0x50;
        private const int AWhileWokenAt = 0x54;
        private const int OthersReadyAt = 0x58;
        private const int WorkersWantedAt = 0x5C;
        private const int TimedParksAt = 0x60;

        // Shared page.
        private const int OnAt = 0x00;
        private const int IdleWorkersAt = 0x04;
        private const int OneAwakeAt = 0x08;
        private const int HostLevelAt = 0x0C;
        private const int ComingWorkersAt = 0x10;
        private const int ClockReadyAt = 0x14;
        private const int DeadlinesPendingAt = 0x40;
        private const int RingsAt = 0x100;
        private const int DeadlineBitsAt = RingsAt + (Levels << RingStrideShift);
        private const int RingStrideShift = 7;
        private const int HeadAt = 0x00;
        private const int TailAt = 0x40;

        public const int Levels = 4;
        private const int RingEntries = 1024;
        private const int EntryShift = 4;
        private const int RingBytesShift = 14;

        // A wake looks for room before its exchange, and every processor can be between the two.
        public const int RingRoom = 256;

        public const int MostWakes = 64;

        private const uint NoHostLevel = 0xFF;
        private const int TurnsBeforeHost = 8;
        private const uint GsBaseMsr = 0xC0000101;
        private const uint TscAuxMsr = 0xC0000103;

        private const int RaxSlot = 0;
        private const int RcxSlot = 2;
        private const int RdxSlot = 3;
        private const int RspSlot = 6;
        private const int R8Slot = 8;
        private const int R9Slot = 9;
        private const int R10Slot = 10;
        private const int R11Slot = 11;

        private readonly IGuestSwitchBackend _backend;
        private readonly GuestKernelHost _kernel;
        private readonly IGuestThreadHost _host;
        private readonly GuestSyscallEntry _entry;
        private readonly ushort _codeSelector;
        private readonly ushort _dataSelector;
        private readonly ushort _segmentSelector;
        private readonly ulong _areas;
        private readonly byte* _areasHost;
        private readonly ulong _shared;
        private readonly byte* _sharedHost;
        private readonly ulong _rings;
        private readonly byte* _ringsHost;
        private readonly bool _compacted = (X86Base.CpuId(0xD, 1).Eax & 2) != 0;
        private readonly uint _longRunCycles;
        private int _clients;
        private int _hostWaits;
        private readonly uint _soonCycles;
        private readonly uint _awhileCycles;

        public int Places { get; }

        private GuestThreadSwitch(GuestKernelHost kernel, IGuestSwitchBackend backend, IGuestThreadHost host, GuestSyscallEntry entry, ushort codeSelector,
            ushort dataSelector, ushort segmentSelector, int places, ulong cyclesPerSecond, ulong areas, IntPtr areasHost, ulong shared, IntPtr sharedHost, ulong rings, IntPtr ringsHost)
        {
            _kernel = kernel;
            _backend = backend;
            _host = host;
            _entry = entry;
            _codeSelector = codeSelector;
            _dataSelector = dataSelector;
            _segmentSelector = segmentSelector;
            Places = places;
            _longRunCycles = (uint)Math.Min(cyclesPerSecond * (ulong)host.LongRunTicks / (ulong)Stopwatch.Frequency, int.MaxValue);
            _soonCycles = (uint)Math.Min(cyclesPerSecond / 20000, int.MaxValue);
            _awhileCycles = (uint)Math.Min(cyclesPerSecond / 25000, int.MaxValue);
            _areas = areas;
            _areasHost = (byte*)areasHost;
            _shared = shared;
            _sharedHost = (byte*)sharedHost;
            _rings = rings;
            _ringsHost = (byte*)ringsHost;
            NoteHostLevel(-1);
        }

        // Place 0 stands for no thread.
        public static GuestThreadSwitch? TryCreate(GuestKernelHost kernel, IGuestSwitchBackend backend, IGuestThreadHost host, GuestSyscallEntry entry,
            ushort codeSelector, ushort dataSelector, ushort segmentSelector, int places, ulong cyclesPerSecond)
        {
            if (cyclesPerSecond == 0 || !Popcnt.IsSupported || places >= (AreaSize - DeadlineBitsAt) * 8
                || !kernel.TryAllocateMemory((ulong)(places + 1) << AreaShift, out ulong areas, out IntPtr areasHost)
                || !kernel.TryAllocateMemory(AreaSize, out ulong shared, out IntPtr sharedHost)
                || !kernel.TryAllocateMemory((ulong)Levels << RingBytesShift, out ulong rings, out IntPtr ringsHost))
                return null;

            return new GuestThreadSwitch(kernel, backend, host, entry, codeSelector, dataSelector, segmentSelector, places, cyclesPerSecond, areas, areasHost, shared, sharedHost,
                rings, ringsHost);
        }

        private byte* Area(int place) => _areasHost + ((long)place << AreaShift);

        public ref long Word(int place) => ref *(long*)(Area(place) + WordAt);

        private ulong AreaAddress(int place) => place == 0 ? 0 : _areas + ((ulong)place << AreaShift);

        private int PlaceAt(ulong area) => area == 0 ? 0 : (int)((area - _areas) >> AreaShift);

        public void SetAffinity(int place, ulong mask) => Volatile.Write(ref *(ulong*)(Area(place) + AffinityAt), mask);

        public void OpenPlace(int place, ulong segmentBase)
        {
            byte* area = Area(place);
            *(ulong*)(area + SegmentBaseAt) = _entry == GuestSyscallEntry.Syscall ? segmentBase : _backend.UserSegmentDescriptor;
            if (_entry == GuestSyscallEntry.InterruptGate)
                SegmentDescriptor.WriteBase(new Span<byte>(area + SegmentBaseAt, sizeof(ulong)), segmentBase);
            *(long*)(area + RunCyclesAt) = 0;
            *(long*)(area + LastWakeAt) = 0;
            *(long*)(area + IntervalAt) = 0;
            area[ParksSoonAt] = 0;
            *(int*)(area + WaitsAt) = 0;
            long word = Volatile.Read(ref Word(place));
            Volatile.Write(ref Word(place), NextPark(word));
        }

        private static long NextPark(long word) => (long)((ulong)(word >> GuestThreadWord.ParkShift) + 1 << GuestThreadWord.ParkShift);

        public ulong Argument(int place) => *(ulong*)(Area(place) + ArgumentAt);

        public ref int Link(int place) => ref *(int*)(Area(place) + LinkAt);

        // A WOW64 call has its arguments on the stack.
        public void RestoreCall(int place, CpuContext context)
        {
            ulong* call = (ulong*)(Area(place) + CallAt);
            context.RAX = call[0];
            if (_entry != GuestSyscallEntry.Syscall)
                return;

            context.RCX = context.R10 = call[1];
            context.RDX = call[2];
            context.R8 = call[3];
            context.R9 = call[4];
        }

        public void KeepCall(int place, CpuContext context, uint number)
        {
            ulong* call = (ulong*)(Area(place) + CallAt);
            call[0] = number;
            call[1] = context.R10;
            call[2] = context.RDX;
            call[3] = context.R8;
            call[4] = context.R9;
        }

        // Save comes first, because ring 0 can start the thread from here on.
        public void ParkForHost(int place, GuestWaitClient client, ulong argument)
        {
            *(ulong*)(Area(place) + ArgumentAt) = argument;
            *(long*)(Area(place) + IntervalAt) = 0;
            ref long word = ref Word(place);
            long seen = Volatile.Read(ref word), was;
            while ((was = Interlocked.CompareExchange(ref word, NextPark(seen) | (seen & (GuestThreadWord.LevelMask | GuestThreadWord.Alert))
                | GuestThreadWord.Parked | (long)client << GuestThreadWord.ClientShift, seen)) != seen)
                seen = was;
        }

        public long TakeRunCycles(int place) => Interlocked.Exchange(ref *(long*)(Area(place) + RunCyclesAt), 0);

        public long RunCycles(int place) => Volatile.Read(ref *(long*)(Area(place) + RunCyclesAt));

        public long StartedCycles(int place) => Volatile.Read(ref *(long*)(Area(place) + StartedAt));

        public int TakeWaits(int place) => Interlocked.Exchange(ref *(int*)(Area(place) + WaitsAt), 0);

        public void ReadRunHistory(int place, out byte longRuns, out long cyclesSinceWait)
        {
            longRuns = Area(place)[LongRunsAt];
            cyclesSinceWait = *(long*)(Area(place) + CyclesSinceWaitAt);
        }

        public void WriteRunHistory(int place, byte longRuns, long cyclesSinceWait, long now)
        {
            byte* area = Area(place);
            area[LongRunsAt] = longRuns;
            *(long*)(area + CyclesSinceWaitAt) = cyclesSinceWait;
            Volatile.Write(ref *(long*)(area + StartedAt), now);
        }

        public void Save(int place, CpuContext context)
        {
            ulong* slots = (ulong*)Area(place);
            slots[0] = context.RAX; slots[1] = context.RBX; slots[2] = context.RCX; slots[3] = context.RDX;
            slots[4] = context.RSI; slots[5] = context.RDI; slots[7] = context.RBP;
            slots[8] = context.R8; slots[9] = context.R9; slots[10] = context.R10; slots[11] = context.R11;
            slots[12] = context.R12; slots[13] = context.R13; slots[14] = context.R14; slots[15] = context.R15;

            ulong* frame = (ulong*)(Area(place) + FrameAt);
            frame[0] = context.RIP; frame[1] = _codeSelector; frame[2] = UserModeFlags.Clamp(context.RFLAGS);
            frame[3] = context.RSP; frame[4] = _dataSelector;

            byte* image = Area(place) + VectorsAt;
            *(ulong*)image = 0;
            *(ushort*)(image + XsaveImage.ControlOffset) = (ushort)context.FPCW;
            *(uint*)(image + XsaveImage.MxcsrOffset) = (uint)context.MXCSR;
            context.Xmm.AsSpan(0, XsaveImage.VectorRegisters * 2).CopyTo(new Span<ulong>(image + XsaveImage.XmmOffset, XsaveImage.VectorRegisters * 2));
            context.YmmHigh.AsSpan(0, XsaveImage.VectorRegisters * 2).CopyTo(new Span<ulong>(image + XsaveImage.YmmHighOffset, XsaveImage.VectorRegisters * 2));
            new Span<byte>(image + XsaveImage.HeaderOffset, XsaveImage.YmmHighOffset - XsaveImage.HeaderOffset).Clear();
            *(ulong*)(image + XsaveImage.HeaderOffset) = XsaveImage.Components;
            if (_compacted)
                *(ulong*)(image + XsaveImage.CompactionOffset) = XsaveImage.Compacted | XsaveImage.Components;
            XsaveImage.WriteX87(image, context.X87, context.FPSW, context.FPTAG);
        }

        public void Load(int place, CpuContext context)
        {
            ulong* slots = (ulong*)Area(place);
            context.RAX = slots[0]; context.RBX = slots[1]; context.RCX = slots[2]; context.RDX = slots[3];
            context.RSI = slots[4]; context.RDI = slots[5]; context.RBP = slots[7];
            context.R8 = slots[8]; context.R9 = slots[9]; context.R10 = slots[10]; context.R11 = slots[11];
            context.R12 = slots[12]; context.R13 = slots[13]; context.R14 = slots[14]; context.R15 = slots[15];

            ulong* frame = (ulong*)(Area(place) + FrameAt);
            context.RIP = frame[0]; context.RFLAGS = frame[2]; context.RSP = frame[3];

            // XSAVE leaves out a component in its initial state, and its part of the image is stale then. XSAVEC counts MXCSR to SSE.
            byte* image = Area(place) + VectorsAt;
            ulong present = *(ulong*)(image + XsaveImage.HeaderOffset);
            context.FPCW = (present & XsaveImage.X87) != 0 ? *(ushort*)(image + XsaveImage.ControlOffset) : XsaveImage.InitialControl;
            context.MXCSR = !_compacted || (present & XsaveImage.Sse) != 0 ? *(uint*)(image + XsaveImage.MxcsrOffset) : XsaveImage.InitialMxcsr;
            CopyComponent(image + XsaveImage.XmmOffset, context.Xmm, (present & XsaveImage.Sse) != 0);
            CopyComponent(image + XsaveImage.YmmHighOffset, context.YmmHigh, (present & XsaveImage.Avx) != 0);
            XsaveImage.ReadX87(image, context.X87, out context.FPSW, out context.FPTAG);
        }

        private static void CopyComponent(byte* source, ulong[] target, bool present)
        {
            Span<ulong> values = target.AsSpan(0, XsaveImage.VectorRegisters * 2);
            if (present)
                new ReadOnlySpan<ulong>(source, values.Length).CopyTo(values);
            else
                values.Clear();
        }

        private static byte* Record(GuestProcessor processor) => (byte*)processor.SyscallSpill + RecordAt;

        // place 0 is a thread without a place. The processor then has no thread that could park.
        public void Attach(int place, int worker)
        {
            GuestProcessor processor = _backend.Pool.Current;
            byte* record = Record(processor);
            processor.Worker = worker;
            *(long*)(record + RunningWordAt) = GuestThreadWord.Running | (long)processor.PoolIndex << GuestThreadWord.ProcessorShift;
            *(int*)(record + StopAtPickAt) = 0;
            *(int*)(record + HostTurnsAt) = 0;
            Volatile.Write(ref *(int*)(record + UntakenWakeAt), 0);
            processor.SeenParks = *(long*)(record + ParksAt);
            if (!processor.AtPick)
                processor.ArrivedAtPick = false;
            if (place != 0)
            {
                ref long word = ref Word(place);
                long seen = Volatile.Read(ref word), was;
                if (RankedLock.OrderChecked && GuestThreadWord.OwnerOf(seen) != GuestThreadWord.Host)
                    Environment.FailFast($"[GuestThreads] The host runs place {place} while its word is 0x{seen:X}.");

                while ((was = Interlocked.CompareExchange(ref word, seen & ~(GuestThreadWord.OwnerMask | GuestThreadWord.ProcessorMask | GuestThreadWord.ClientMask)
                    | *(long*)(record + RunningWordAt), seen)) != seen)
                    seen = was;
            }

            Volatile.Write(ref *(ulong*)(record + ThreadAt), AreaAddress(place));
        }

        public void Detach(int place)
        {
            Volatile.Write(ref *(ulong*)(Record(_backend.Pool.Current) + ThreadAt), 0);
            if (place != 0)
                TryGiveToHost(place, GuestThreadWord.Running);
        }

        public bool TryTakeWord(int place, long seen)
        {
            long next = seen & ~(GuestThreadWord.OwnerMask | GuestThreadWord.ProcessorMask | GuestThreadWord.ClientMask | GuestThreadWord.HostOnly);
            return Interlocked.CompareExchange(ref Word(place), next, seen) == seen;
        }

        public bool TryGiveToHost(int place, long from)
        {
            ref long word = ref Word(place);
            long seen = Volatile.Read(ref word);
            while ((seen & GuestThreadWord.OwnerMask) == from)
            {
                if (TryTakeWord(place, seen))
                    return true;
                seen = Volatile.Read(ref word);
            }

            return false;
        }

        public void ClearProcessors()
        {
            foreach (GuestProcessor processor in _backend.Pool.Snapshot)
            {
                if (processor.SyscallSpill != IntPtr.Zero)
                    Volatile.Write(ref *(ulong*)(Record(processor) + ThreadAt), 0);
            }
        }

        public int WorkerOf(int processor) => _backend.Pool.Snapshot[processor].Worker;

        public void StopProcessor(int processor) => _backend.Pool.Stop(_backend.Pool.Snapshot[processor]);

        public void StandAtPick() => StandAtPick(_backend.Pool.Current);

        private void StandAtPick(GuestProcessor processor)
        {
            _backend.StandAtPick(processor, processor.SyscallStubGpa + _kernel.Layout.PickResumeOffset, processor.ArrivedAtPick);
            processor.AtPick = true;
            processor.ArrivedAtPick = false;
        }

        public void MoveProcessor(GuestProcessor processor, uint left, uint entered) => _backend.MoveProcessor(processor, left, entered);

        public void LeaveProcessor(uint threadId) => _backend.LeaveProcessor(threadId);

        // The slice is over and the processor stands at the pick, so the thread goes back untouched.
        public GuestRunEnd LeavePick(GuestProcessor processor)
        {
            processor.AtPick = false;
            return NoteSwitch(processor, atPick: true);
        }

        // After each run and before any handler.
        public GuestRunEnd Settle(GuestProcessor processor, ulong offset, bool ring0, bool halted, bool stopped, bool stopDue)
        {
            byte* record = Record(processor);
            GuestSyscallStub layout = _kernel.Layout;
            processor.AtPick = false;
            processor.ArrivedAtPick = false;
            bool inSwitch = ring0 && !halted && layout.IsInSwitch(offset);
            if (inSwitch && !stopped)
            {
                string reason = $"Processor {processor.PoolIndex} left the guest inside a thread switch at +0x{offset:X}.";
                _host.SwitchFailed(reason);
                throw new InvalidOperationException(reason);
            }

            if (inSwitch && !layout.IsStarting(offset))
            {
                Volatile.Write(ref *(int*)(record + StopAtPickAt), 1);
                processor.RunsOn = true;
                return GuestRunEnd.RunOn;
            }

            // Not before, because a processor that has to go on can have the lock of a cell, and this takes the scheduler lock.
            int wanted = *(int*)(record + WorkersWantedAt);
            if (wanted != 0)
            {
                *(int*)(record + WorkersWantedAt) = 0;
                _host.WakeWorkers(wanted);
            }

            if (processor.RunsOn)
            {
                processor.RunsOn = false;
                Volatile.Write(ref *(int*)(record + StopAtPickAt), 0);
            }

            if (inSwitch)
            {
                if (stopDue)
                    return NoteSwitch(processor, atPick: true);

                StandAtPick(processor);
                return GuestRunEnd.AtPick;
            }

            bool atPick = halted && offset == layout.PickResumeOffset;
            processor.ArrivedAtPick = atPick;
            bool served = halted && layout.IsServedStop(offset);
            if (atPick && *(ulong*)(record + ThreadAt) != 0 && !stopDue)
            {
                processor.AtPick = true;
                return GuestRunEnd.AtPick;
            }

            if (atPick || *(long*)(record + ParksAt) != processor.SeenParks)
            {
                GuestRunEnd end = NoteSwitch(processor, atPick);
                if (end != GuestRunEnd.Ordinary)
                    return end;
            }

            return served ? GuestRunEnd.CallServed : GuestRunEnd.Ordinary;
        }

        private GuestRunEnd NoteSwitch(GuestProcessor processor, bool atPick)
        {
            byte* record = Record(processor);
            processor.SeenParks = *(long*)(record + ParksAt);
            GuestRunEnd end = _host.ProcessorSwitched(processor, PlaceAt(*(ulong*)(record + ThreadAt)), atPick);
            if (end == GuestRunEnd.NoThread)
                *(ulong*)(record + ThreadAt) = 0;
            return end;
        }

        // NT runs a woken thread on another processor at once. Here its waker loses the slice when nobody took the thread for
        // one to two sweeps.
        public bool TakeUntakenWake(GuestProcessor processor)
        {
            if (processor.SyscallSpill == IntPtr.Zero)
                return false;

            ref int mark = ref *(int*)(Record(processor) + UntakenWakeAt);
            return Volatile.Read(ref mark) switch
            {
                1 => Interlocked.CompareExchange(ref mark, 2, 1) == 0,
                2 => Interlocked.CompareExchange(ref mark, 0, 2) == 2,
                _ => false,
            };
        }

        // Ring 0 reads it as one bit for each client.
        public bool On => Volatile.Read(ref *(int*)(_sharedHost + OnAt)) != 0;

        public void TurnOn(bool locksToGoOn) => Volatile.Write(ref *(int*)(_sharedHost + OnAt), locksToGoOn ? _clients & ~_hostWaits : _clients);

        public void TurnOff() => Volatile.Write(ref *(int*)(_sharedHost + OnAt), 0);

        // Once every call of the client registered, and before the first run. A client that the host can wait for inside a switch
        // works only where a processor needs no lock to go on.
        public void Enable(GuestWaitClient client, bool hostWaits = false)
        {
            _clients |= 1 << (int)client;
            if (hostWaits)
                _hostWaits |= 1 << (int)client;
        }

        public bool IsOn(GuestWaitClient client) => (Volatile.Read(ref *(int*)(_sharedHost + OnAt)) & 1 << (int)client) != 0;

        // Under the scheduler lock.
        public void NoteIdle(int idle, int coming, int workers)
        {
            Volatile.Write(ref *(int*)(_sharedHost + ComingWorkersAt), coming);
            Volatile.Write(ref *(int*)(_sharedHost + IdleWorkersAt), idle);
            Volatile.Write(ref *(int*)(_sharedHost + OneAwakeAt), idle >= workers - 1 ? 1 : 0);
        }

        // Under the scheduler lock. -1 when no thread waits in the host's queues.
        public void NoteHostLevel(int level) => Volatile.Write(ref *(uint*)(_sharedHost + HostLevelAt), level < 0 ? NoHostLevel : (uint)Math.Min(level, Levels - 1));

        private byte* Ring(int level) => _sharedHost + RingsAt + (level << RingStrideShift);

        // A processor that is stopped between its take of a position and the write of the entry needs a worker to go on, so
        // such an entry is not ready.
        public bool HasEntry(int level)
        {
            while (true)
            {
                long head = Volatile.Read(ref *(long*)(Ring(level) + HeadAt));
                byte* entry = Entry(level, head);
                long filled = Volatile.Read(ref *(long*)entry) - (Lap(head) + 1);
                if (filled < 0)
                    return false;

                // A wake changes the word before it writes the entry, so an entry of a thread that is not ready is stale.
                if (filled == 0 && (GuestThreadWord.OwnerOf(Volatile.Read(ref Word(PlaceAt(*(ulong*)(entry + 8))))) == GuestThreadWord.Ready
                    || !TryDrop(level, head, entry, out _)))
                    return true;
            }
        }

        private bool TryDrop(int level, long head, byte* entry, out int place)
        {
            place = 0;
            if (Interlocked.CompareExchange(ref *(long*)(Ring(level) + HeadAt), head + 1, head) != head)
                return false;

            place = PlaceAt(*(ulong*)(entry + 8));
            Volatile.Write(ref *(long*)entry, Lap(head) + RingEntries);
            return true;
        }

        private byte* Entry(int level, long position) => _ringsHost + ((long)level << RingBytesShift) + ((position & (RingEntries - 1)) << EntryShift);

        private static long Lap(long position) => position & ~(long)(RingEntries - 1);

        // An entry can be stale. The caller tries the word.
        public bool TryTakeEntry(int level, out int place)
        {
            byte* ring = Ring(level);
            while (true)
            {
                long head = Volatile.Read(ref *(long*)(ring + HeadAt));
                byte* entry = Entry(level, head);
                long filled = Volatile.Read(ref *(long*)entry) - (Lap(head) + 1);
                if (filled < 0)
                {
                    place = 0;
                    return false;
                }

                if (filled == 0 && TryDrop(level, head, entry, out place))
                    return true;
            }
        }

        public GuestSwitchStats Stats
        {
            get
            {
                GuestSwitchStats sum = default;
                foreach (IntPtr spill in _kernel.SpillPages())
                {
                    byte* record = (byte*)spill + RecordAt;
                    sum.Parks += *(ulong*)(record + ParksAt);
                    sum.TimedParks += *(ulong*)(record + TimedParksAt);
                    sum.Switches += *(ulong*)(record + SwitchesAt);
                    sum.Nobody += *(ulong*)(record + NobodyAt);
                    sum.ForHost += *(ulong*)(record + ForHostAt);
                    sum.Wakes += *(ulong*)(record + WakesAt);
                    sum.WakesLeft += *(ulong*)(record + WakesLeftAt);
                }

                return sum;
            }
        }

        private static AssemblerMemoryOperand Q(AssemblerRegister64 at, int offset = 0) => __qword_ptr[at + offset];

        private static AssemblerMemoryOperand D(AssemblerRegister64 at, int offset = 0) => __dword_ptr[at + offset];

        public void SetClockReady(bool ready) => Volatile.Write(ref *(int*)(_sharedHost + ClockReadyAt), ready ? 1 : 0);

        public bool DeadlinesEnabled => Volatile.Read(ref *(int*)(_sharedHost + ClockReadyAt)) != 0;

        public long Interval(int place) => Volatile.Read(ref *(long*)(Area(place) + IntervalAt));

        public bool TakePendingDeadlines()
        {
            ref int pending = ref *(int*)(_sharedHost + DeadlinesPendingAt);
            return Volatile.Read(ref pending) != 0 && Interlocked.Exchange(ref pending, 0) != 0;
        }

        public ulong TakeDeadlineBits(int first)
        {
            ref long bits = ref *(long*)(_sharedHost + DeadlineBitsAt + first / 8);
            return Volatile.Read(ref bits) == 0 ? 0 : (ulong)Interlocked.Exchange(ref bits, 0);
        }

        private static void ReadCycles(Assembler a, AssemblerRegister64 into)
        {
            a.rdtsc();
            a.shl(rdx, 32);
            a.or(rax, rdx);
            a.mov(into, rax);
        }

        // R11 holds the interval in 100 ns units, or zero for no deadline. Client steps preserve R8 to R11.
        public void EmitPark(GuestKernelCallBuilder b, GuestWaitClient client, long stops, uint status, AssemblerRegister64 argument,
            GuestParkSteps steps = default)
        {
            Assembler a = b.Asm;
            Label retry = a.CreateLabel(), brief = a.CreateLabel(), few = a.CreateLabel(), noWake = a.CreateLabel(), undo = a.CreateLabel();
            int stopsPark = (int)(stops | GuestThreadWord.HostOnly);

            EmitOpening(b, client);
            a.mov(rbx, Q(rbp, ThreadAt));
            a.test(rbx, rbx);
            a.jz(b.Abort);
            a.test(D(rbx, WordAt), stopsPark);
            a.jnz(b.Abort);
            Label clockReady = a.CreateLabel();
            a.test(r11, r11);
            a.jz(clockReady);
            a.cmp(D(rdi, ClockReadyAt), 0);
            a.je(b.Decline);
            a.Label(ref clockReady);
            a.mov(Q(rbx, IntervalAt), r11);
            a.mov(Q(rbx, ArgumentAt), argument);

            b.LoadAddress(rsi, b.SpillAddress);
            SaveRegisters(a, status);
            a.mov(eax, (int)XsaveImage.Components);
            a.xor(edx, edx);
            SaveVectors(a);

            ReadCycles(a, r12);
            a.mov(r13, r12);
            a.sub(r13, Q(rbx, StartedAt));
            a.mov(r14, r13);
            a.add(r14, Q(rbx, CyclesSinceWaitAt));
            a.xor(eax, eax);
            a.cmp(r14, (int)_awhileCycles);
            a.setge(al);
            a.shl(eax, GuestThreadWord.RunsAWhileShift);
            a.movzx(ecx, __byte_ptr[rbx + LongRunsAt]);
            a.add(ecx, ecx);
            a.cmp(r14, (int)_longRunCycles);
            a.jl(brief);
            a.or(ecx, 1);
            a.Label(ref brief);
            a.movzx(r15d, cl);
            a.popcnt(ecx, r15d);
            a.lea(r14d, __[rax + (int)(GuestThreadWord.Parked | (long)client << GuestThreadWord.ClientShift)]);
            a.cmp(ecx, _host.LongRunsNeeded);
            a.jl(few);
            a.or(r14d, (int)GuestThreadWord.RunsLong);
            a.Label(ref few);

            b.BeginSwitch();
            steps.Decide?.Invoke();

            // Written before the exchange, because another processor can start the thread right after it.
            a.add(Q(rbx, RunCyclesAt), r13);
            a.mov(Q(rbx, StartedAt), r12);
            a.mov(__byte_ptr[rbx + LongRunsAt], r15b);
            a.xor(ecx, ecx);
            a.mov(Q(rbx, CyclesSinceWaitAt), rcx);
            a.inc(D(rbx, WaitsAt));
            a.mov(rax, Q(rbx, LastWakeAt));
            a.test(rax, rax);
            a.jz(noWake);
            a.sub(r12, rax);
            a.cmp(r12, (int)_soonCycles);
            a.setb(__byte_ptr[rbx + ParksSoonAt]);
            a.mov(Q(rbx, LastWakeAt), rcx);
            a.Label(ref noWake);
            a.nop();

            a.Label(ref retry);
            a.mov(rax, Q(rbx, WordAt));
            a.test(eax, stopsPark);
            a.jnz(undo);
            a.mov(rcx, rax);
            a.shr(rcx, GuestThreadWord.ParkShift);
            a.inc(ecx);
            a.shl(rcx, GuestThreadWord.ParkShift);
            a.mov(edx, eax);
            a.and(edx, (int)(GuestThreadWord.LevelMask | GuestThreadWord.Alert));
            a.or(rcx, rdx);
            a.or(rcx, r14);
            a.@lock.cmpxchg(Q(rbx, WordAt), rcx);
            a.jnz(retry);
            b.CommitReadOnly();
            steps.Parked?.Invoke();

            // The place can already be in a later park. The bit only asks the host to read its current word.
            Label published = a.CreateLabel();
            a.test(r11, r11);
            a.jz(published);
            LoadPlace(b, rax);
            a.inc(Q(rbp, TimedParksAt));
            a.@lock.bts(Q(rdi, DeadlineBitsAt), rax);
            a.mov(D(rdi, DeadlinesPendingAt), 1);
            a.Label(ref published);
            a.xor(ecx, ecx);
            a.mov(Q(rbp, ThreadAt), rcx);
            a.mov(D(rbp, UntakenWakeAt), ecx);
            a.inc(Q(rbp, ParksAt));
            b.CountServed();
            a.jmp(b.Pick);

            a.Label(ref undo);
            a.sub(Q(rbx, RunCyclesAt), r13);
            a.sub(Q(rbx, StartedAt), r13);
            a.dec(D(rbx, WaitsAt));
            steps.Undone?.Invoke();
            a.jmp(b.Abort);
            b.EndSwitchWithoutReturn();
        }

        private void SaveRegisters(Assembler a, uint status)
        {
            void Copy(int slot)
            {
                a.mov(rcx, Q(rsi, slot * 8));
                a.mov(Q(rbx, slot * 8), rcx);
            }

            a.mov(rcx, Q(rsi, RaxSlot * 8));
            a.mov(Q(rbx, CallAt), rcx);
            if (_entry == GuestSyscallEntry.InterruptGate)
            {
                for (int slot = 1; slot < R8Slot; slot++)
                    Copy(slot);
                for (int item = 0; item < 5; item++)
                {
                    a.mov(rcx, Q(rsi, (GuestSyscallStub.FrameSlot + item) * 8));
                    if (item == 2)
                        ClampFlags(a, rcx);
                    a.mov(Q(rbx, FrameAt + item * 8), rcx);
                }
            }
            else
            {
                foreach (int slot in new[] { 1, 4, 5, 7, 12, 13, 14, 15 })
                    Copy(slot);

                int[] arguments = { R10Slot, RdxSlot, R8Slot, R9Slot };
                for (int i = 0; i < arguments.Length; i++)
                {
                    a.mov(rcx, Q(rsi, arguments[i] * 8));
                    a.mov(Q(rbx, CallAt + (i + 1) * 8), rcx);
                }

                // NT: a system call returns with RCX = RIP, R11 = RFLAGS, R8 = RSP and RDX, R9 and R10 zero.
                Copy(RcxSlot);
                a.mov(Q(rbx, FrameAt), rcx);
                Copy(R11Slot);
                ClampFlags(a, rcx);
                a.mov(Q(rbx, FrameAt + 16), rcx);
                a.mov(rcx, Q(rsi, RspSlot * 8));
                a.mov(Q(rbx, FrameAt + 24), rcx);
                a.mov(Q(rbx, R8Slot * 8), rcx);
                a.mov(rcx, Q(rsi, (GuestSyscallStub.FrameSlot + 1) * 8));
                a.mov(Q(rbx, FrameAt + 8), rcx);
                a.mov(rcx, Q(rsi, (GuestSyscallStub.FrameSlot + 4) * 8));
                a.mov(Q(rbx, FrameAt + 32), rcx);
                a.xor(ecx, ecx);
                a.mov(Q(rbx, RdxSlot * 8), rcx);
                a.mov(Q(rbx, R9Slot * 8), rcx);
                a.mov(Q(rbx, R10Slot * 8), rcx);
            }

            a.mov(ecx, (int)status);
            a.mov(Q(rbx, RaxSlot * 8), rcx);
        }

        private static void ClampFlags(Assembler a, AssemblerRegister64 flags)
        {
            a.and(flags, (int)UserModeFlags.ClampKeep);
            a.or(flags, (int)UserModeFlags.ClampSet);
        }

        private void SaveVectors(Assembler a)
        {
            AssemblerMemoryOperand image = __[rbx + VectorsAt];
            bool wide = _entry == GuestSyscallEntry.Syscall;
            if (_compacted && wide)
                a.xsavec64(image);
            else if (_compacted)
                a.xsavec(image);
            else if (wide)
                a.xsave64(image);
            else
                a.xsave(image);
        }

        // RBP = the processor record, RDI = the shared page. Each call of a client starts with it.
        public void EmitOpening(GuestKernelCallBuilder b, GuestWaitClient client)
        {
            b.LoadAddress(rbp, b.SpillAddress + RecordAt);
            b.LoadAddress(rdi, _shared);
            b.Asm.test(D(rdi, OnAt), 1 << (int)client);
            b.Asm.jz(b.Decline);
        }

        public void LoadArea(GuestKernelCallBuilder b, AssemblerRegister64 place, AssemblerRegister64 scratch)
        {
            b.LoadAddress(scratch, _areas);
            b.Asm.shl(place, AreaShift);
            b.Asm.add(place, scratch);
        }

        public static AssemblerMemoryOperand WordOf(AssemblerRegister64 area) => Q(area, WordAt);

        public static AssemblerMemoryOperand LinkOf(AssemblerRegister64 area) => D(area, LinkAt);

        public void LoadPlace(GuestKernelCallBuilder b, AssemblerRegister64 place)
        {
            b.LoadAddress(place, _areas);
            b.Asm.neg(place);
            b.Asm.add(place, rbx);
            b.Asm.shr(place, AreaShift);
        }

        // RBX = the area of the thread that makes the call. A thread that has none, or that the host wants, goes to the host.
        public static void EmitCaller(GuestKernelCallBuilder b)
        {
            Assembler a = b.Asm;
            a.mov(rbx, Q(rbp, ThreadAt));
            a.test(rbx, rbx);
            a.jz(b.Abort);
            a.test(D(rbx, WordAt), (int)GuestThreadWord.HostOnly);
            a.jnz(b.Abort);
        }

        // RAX is the word of the thread and R11 its area, inside a switch. look reads the word again, and other takes a thread that
        // is not parked for this client.
        public void EmitWake(GuestKernelCallBuilder b, GuestWaitClient client, Label look, Label other)
        {
            Assembler a = b.Asm;
            a.test(eax, (int)GuestThreadWord.HostOnly);
            a.jnz(b.Decline);
            a.test(eax, (int)GuestThreadWord.OwnerMask);
            a.jz(b.Decline);
            EmitCheckParked(b, client, other);
            EmitWakeRoom(b, b.Decline);
            EmitMakeReady(b, look);
            b.CommitReadOnly();
            a.nop();
            EmitNoteWake(b);
        }

        // RAX is the word of the thread. Changes RCX.
        public static void EmitCheckParked(GuestKernelCallBuilder b, GuestWaitClient client, Label other)
        {
            b.Asm.mov(ecx, eax);
            b.Asm.and(ecx, (int)(GuestThreadWord.OwnerMask | GuestThreadWord.ClientMask));
            b.Asm.cmp(ecx, (int)(GuestThreadWord.Parked | (long)client << GuestThreadWord.ClientShift));
            b.Asm.jne(other);
        }

        // Room for the wakes of one call. Nothing changed yet when it goes to leave. Changes RBX and RCX.
        public void EmitWakeRoom(GuestKernelCallBuilder b, Label leave)
        {
            Assembler a = b.Asm;
            Label full = a.CreateLabel(), room = a.CreateLabel();
            a.xor(ebx, ebx);
            for (int level = 0; level < Levels; level++)
            {
                int ring = RingsAt + (level << RingStrideShift);

                // The head first, because a take between the two reads must not make the count negative.
                a.mov(rcx, Q(rdi, ring + HeadAt));
                a.neg(rcx);
                a.add(rcx, Q(rdi, ring + TailAt));
                a.cmp(rcx, RingEntries - RingRoom - MostWakes);
                a.jge(full);
                a.add(ebx, ecx);
            }

            a.mov(D(rbp, OthersReadyAt), ebx);
            a.mov(D(rbp, LongWokenAt), 0);
            a.mov(D(rbp, AWhileWokenAt), 0);
            a.jmp(room);
            a.Label(ref full);
            a.inc(Q(rbp, WakesLeftAt));
            a.jmp(leave);
            a.Label(ref room);
            a.nop();
        }

        // RAX is the word of the parked thread and R11 its area. look reads the word again. Changes RAX, RBX, RCX, R8, R9, R12 and
        // R13.
        public void EmitMakeReady(GuestKernelCallBuilder b, Label look)
        {
            Assembler a = b.Asm;
            Label position = a.CreateLabel(), attempt = a.CreateLabel();
            a.movzx(ebx, ah);
            LoadRing(b);
            a.mov(rcx, rax);
            a.and(rcx, unchecked((int)~GuestThreadWord.ClientMask));
            a.or(rcx, (int)GuestThreadWord.Ready);
            a.@lock.cmpxchg(Q(r11, WordAt), rcx);
            a.jnz(look);
            a.mov(ecx, eax);
            a.shr(ecx, GuestThreadWord.RunsAWhileShift);
            a.add(D(rbp, AWhileWokenAt), ecx);
            a.test(eax, (int)GuestThreadWord.RunsLong);
            a.jz(position);
            a.inc(D(rbp, LongWokenAt));

            a.Label(ref position);
            a.mov(rax, Q(r12, TailAt));
            a.Label(ref attempt);
            LoadEntry(a);
            a.cmp(Q(rcx), r8);
            a.jne(position);
            a.lea(r9, __[rax + 1]);
            a.@lock.cmpxchg(Q(r12, TailAt), r9);
            a.jnz(attempt);
            a.mov(Q(rcx, 8), r11);
            a.inc(r8);

            // A full fence. A worker counts itself idle and then looks here, and this call reads the count of idle workers next.
            a.xchg(Q(rcx), r8);
            a.inc(Q(rbp, WakesAt));
        }

        // Changes RAX, RBX, RCX and RDX.
        public static void EmitNoteWake(GuestKernelCallBuilder b)
        {
            Assembler a = b.Asm;
            Label noWaker = a.CreateLabel(), counted = a.CreateLabel(), wanted = a.CreateLabel(), enough = a.CreateLabel(), one = a.CreateLabel(), alone = a.CreateLabel(), stays = a.CreateLabel();
            a.mov(rbx, Q(rbp, ThreadAt));

            // Only the host can wake a worker. Several threads that one call wakes are work for several processors, when they run a
            // while. This processor takes one of them when its thread parks soon.
            a.mov(ecx, D(rbp, AWhileWokenAt));
            a.cmp(ecx, 1);
            a.jbe(alone);
            a.test(rbx, rbx);
            a.jz(stays);
            a.movzx(eax, __byte_ptr[rbx + ParksSoonAt]);
            a.sub(ecx, eax);
            a.Label(ref stays);
            a.cmp(ecx, D(rdi, ComingWorkersAt));
            a.jg(wanted);

            // The rule of EnqueueMlfqThread for one thread. A long run is worth a worker, and one awake worker needs a second one.
            a.Label(ref alone);
            a.mov(ecx, D(rbp, LongWokenAt));
            a.cmp(ecx, D(rdi, ComingWorkersAt));
            a.jg(wanted);
            a.cmp(D(rdi, OneAwakeAt), 0);
            a.je(enough);
            a.cmp(D(rbp, OthersReadyAt), 0);
            a.jne(enough);
            a.test(rbx, rbx);
            a.jz(one);
            a.cmp(__byte_ptr[rbx + ParksSoonAt], 0);
            a.jne(enough);
            a.Label(ref one);
            a.mov(ecx, 1);
            a.Label(ref wanted);
            a.cmp(ecx, D(rdi, IdleWorkersAt));
            a.cmovg(ecx, D(rdi, IdleWorkersAt));
            a.cmp(ecx, D(rdi, ComingWorkersAt));
            a.jle(enough);
            a.mov(D(rbp, WorkersWantedAt), ecx);
            a.Label(ref enough);
            a.test(rbx, rbx);
            a.jz(noWaker);
            ReadCycles(a, rcx);
            a.mov(Q(rbx, LastWakeAt), rcx);
            a.Label(ref noWaker);
            a.cmp(D(rbp, UntakenWakeAt), 0);
            a.jne(counted);
            a.mov(D(rbp, UntakenWakeAt), 1);
            a.Label(ref counted);
            a.nop();
        }

        public static void EmitStop(Assembler a, ref Label resume)
        {
            Label goOn = a.CreateLabel(), stop = a.CreateLabel();
            a.cmp(D(rbp, StopAtPickAt), 0);
            a.jne(stop);
            a.cmp(D(rbp, WorkersWantedAt), 0);
            a.je(goOn);
            a.Label(ref stop);
            a.hlt();
            a.Label(ref resume);
            a.nop();
            a.Label(ref goOn);
            a.nop();
        }

        // R12 = the ring of the level in RBX, R13 = its entries. Keeps RBX.
        private void LoadRing(GuestKernelCallBuilder b) => LoadRing(b.Asm, _rings);

        private static void LoadRing(Assembler a, ulong rings)
        {
            a.mov(r12d, ebx);
            a.shl(r12d, RingStrideShift);
            a.lea(r12, __[rdi + r12 + RingsAt]);
            GuestSyscallStub.Lea(a, r13, rings);
            a.mov(ecx, ebx);
            a.shl(ecx, RingBytesShift);
            a.add(r13, rcx);
        }

        // For position RAX: RCX = the entry, R8 = the lap its sequence counts from.
        private static void LoadEntry(Assembler a)
        {
            a.mov(ecx, eax);
            a.and(ecx, RingEntries - 1);
            a.mov(r8, rax);
            a.sub(r8, rcx);
            a.shl(ecx, EntryShift);
            a.add(rcx, r13);
        }

        // Every register but RSP is free, and RSP is not used.
        public GuestPickLabels EmitPick(Assembler a, ulong spillAddress, ulong segmentDescriptor, ref Label pick)
        {
            Label level = a.CreateLabel(), nextLevel = a.CreateLabel(), position = a.CreateLabel(), attempt = a.CreateLabel(),
                claim = a.CreateLabel(), forHost = a.CreateLabel(), halt = a.CreateLabel(), start = a.CreateLabel();
            Label startingEnd = a.CreateLabel(), resume = a.CreateLabel(), end = a.CreateLabel(), allowed = a.CreateLabel(),
                numbered = a.CreateLabel();

            a.Label(ref pick);
            a.cmp(D(rbp, StopAtPickAt), 0);
            a.jne(halt);
            a.xor(ebx, ebx);

            a.Label(ref level);
            LoadRing(a, _rings);
            a.mov(rax, Q(r12, HeadAt));
            a.cmp(rax, Q(r12, TailAt));
            a.je(nextLevel);
            a.cmp(D(rdi, HostLevelAt), ebx);
            a.jb(forHost);
            a.jne(position);
            a.inc(D(rbp, HostTurnsAt));
            a.cmp(D(rbp, HostTurnsAt), TurnsBeforeHost);
            a.ja(forHost);

            a.Label(ref position);
            a.mov(rax, Q(r12, HeadAt));
            a.Label(ref attempt);
            LoadEntry(a);
            a.mov(rdx, Q(rcx));
            a.sub(rdx, r8);
            a.dec(rdx);
            a.jl(nextLevel);
            a.jg(position);
            a.lea(r9, __[rax + 1]);
            a.@lock.cmpxchg(Q(r12, HeadAt), r9);
            a.jnz(attempt);
            a.mov(r10, Q(rcx, 8));
            a.add(r8, RingEntries);
            a.mov(Q(rcx), r8);

            a.mov(rax, Q(r10, WordAt));
            a.Label(ref claim);
            a.mov(ecx, eax);
            a.and(ecx, (int)GuestThreadWord.OwnerMask);
            a.cmp(ecx, (int)GuestThreadWord.Ready);
            a.jne(level);
            a.mov(rcx, rax);
            a.and(rcx, unchecked((int)~GuestThreadWord.OwnerMask));
            a.or(rcx, Q(rbp, RunningWordAt));
            a.@lock.cmpxchg(Q(r10, WordAt), rcx);
            a.jnz(claim);
            a.mov(Q(rbp, ThreadAt), r10);
            a.inc(Q(rbp, SwitchesAt));

            // The area is the whole thread until the iretq, so a stop from here on starts the thread again from it. The test is part
            // of it, because a processor that goes on between the test and its jump would not stop.
            a.Label(ref start);
            a.cmp(D(rbp, StopAtPickAt), 0);
            a.jne(halt);
            ReadCycles(a, rcx);
            a.mov(Q(r10, StartedAt), rcx);

            // NT runs a thread only on the processors of its affinity, and the thread can read the number. A stop starts the thread
            // again from above, so the record of the number comes after the register.
            a.mov(rcx, Q(r10, AffinityAt));
            a.mov(rax, Q(rbp, OwnNumberAt));
            a.bt(rcx, rax);
            a.jc(allowed);
            a.bsf(rax, rcx);
            a.Label(ref allowed);
            a.cmp(rax, Q(rbp, ProcessorNumberAt));
            a.je(numbered);
            a.xor(edx, edx);
            a.mov(ecx, unchecked((int)TscAuxMsr));
            a.wrmsr();
            a.mov(Q(rbp, ProcessorNumberAt), rax);
            a.Label(ref numbered);
            a.mov(eax, (int)XsaveImage.Components);
            a.xor(edx, edx);
            if (_entry == GuestSyscallEntry.Syscall)
            {
                a.xrstor64(__[r10 + VectorsAt]);
                a.mov(ecx, unchecked((int)GsBaseMsr));
                a.mov(eax, D(r10, SegmentBaseAt));
                a.mov(edx, D(r10, SegmentBaseAt + 4));
                a.wrmsr();
            }
            else
            {
                a.xrstor(__[r10 + VectorsAt]);
                a.mov(rax, Q(r10, SegmentBaseAt));
                a.AddInstruction(Instruction.Create(Code.Mov_rm64_r64, new MemoryOperand(Register.RIP, (long)segmentDescriptor, 8), Register.RAX));

                // NT: SwapContext keeps no selectors of a thread and loads the flat ones.
                a.mov(eax, _dataSelector);
                a.mov(ds, eax);
                a.mov(es, eax);
                a.mov(gs, eax);
                a.mov(eax, _segmentSelector);
                a.mov(fs, eax);
            }

            a.lea(rsp, __[r10 + FrameAt]);
            GuestSyscallStub.LoadSlots(a, r10, 1 << RspSlot | 1 << R10Slot);
            a.mov(r10, Q(r10, R10Slot * 8));
            a.iretq();
            a.Label(ref startingEnd);
            a.nop();

            a.Label(ref nextLevel);
            a.inc(ebx);
            a.cmp(ebx, Levels);
            a.jb(level);
            a.inc(Q(rbp, NobodyAt));
            a.jmp(halt);
            a.Label(ref forHost);
            a.inc(Q(rbp, ForHostAt));
            a.mov(D(rbp, HostTurnsAt), 0);

            // The host starts a thread from its area here, also on a processor that never parked one.
            a.Label(ref halt);
            a.hlt();
            a.Label(ref resume);
            GuestSyscallStub.Lea(a, rbp, spillAddress + RecordAt);
            GuestSyscallStub.Lea(a, rdi, _shared);
            a.mov(r10, Q(rbp, ThreadAt));
            a.test(r10, r10);
            a.jnz(start);
            a.jmp(halt);
            a.Label(ref end);
            a.nop();
            return new GuestPickLabels(start, startingEnd, resume, end);
        }
    }

    // Decide can still end the call another way. Undone runs when the call goes to the host instead.
    internal readonly record struct GuestParkSteps(Action? Decide, Action? Parked, Action? Undone);

    internal readonly record struct GuestPickLabels(Label Starting, Label StartingEnd, Label Resume, Label End);

    internal struct GuestSwitchStats
    {
        public ulong Parks, TimedParks, Switches, Nobody, ForHost, Wakes, WakesLeft;
    }
}
