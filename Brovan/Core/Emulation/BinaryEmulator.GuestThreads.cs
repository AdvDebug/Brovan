using System;
using System.Collections.Generic;
using System.Threading;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation
{
    public partial class BinaryEmulator : IGuestThreadHost
    {
        private static readonly bool GuestSwitchOff = Environment.GetEnvironmentVariable("BROVAN_NO_GUEST_SWITCH") == "1";

        // Null when guest ring 0 does not switch threads.
        internal GuestThreadTable? GuestThreads { get; private set; }

        internal int WorkerIndex => Worker.Index;

        // Once, before the clients register their calls.
        internal void CreateGuestThreads()
        {
            if (!GuestSwitchOff)
                GuestThreads = GuestThreadTable.TryCreate(this, Brovan.Core.Settings.MemoryBudget.GuestThreadPlaces);
        }

        private void DropGuestThreads()
        {
            GuestThreads?.Close();
            GuestThreads = null;
        }

        long IGuestThreadHost.LongRunTicks => LongRunTicks;

        int IGuestThreadHost.LongRunsNeeded => LongRunsNeeded;

        internal void PulseParkWaiters()
        {
            if (ParkWaiters != 0)
                SchedulerLock.PulseAll();
        }

        internal int LevelOf(EmulatedThread Thread) => GetMlfqLevelForPriority(Thread.EffectivePriority, Math.Max(1, MlfqLevels));

        internal void EnqueueReady(EmulatedThread Thread)
        {
            if (MlfqLevels > 0)
                EnqueueMlfqThread(Thread, MlfqReadyQueues, MlfqQueuedThreads, MlfqLevels, MlfqSchedulerTick);
        }

        // Under SchedulerLock, also from a host thread that runs no guest thread.
        internal void EnqueueWoken(EmulatedThread Thread)
        {
            if (OnOwnWorker && CurrentThread != null)
            {
                YieldSliceAfterWake(Thread);
                return;
            }

            if (MlfqLevels > 0)
                EnqueueMlfqThread(Thread, MlfqReadyQueues, MlfqQueuedThreads, MlfqLevels, MlfqSchedulerTick, WokeThread: true);
            WakeSignal.Bump();
        }

        // A park in the guest counts as the end of a slice with a wait.
        internal void NoteGuestWaits(EmulatedThread Thread, int Waits)
        {
            Thread.DynamicBoost = ClampInt(Thread.DynamicBoost + WaitBoost * Math.Min(Waits, 16), -16, 16);
            Thread.LastRunTick = MlfqSchedulerTick;
        }

        private void PublishQueuedLevel()
        {
            if (GuestThreads is not { On: true } Table)
                return;

            int Level = 0;
            while (Level < MlfqLevels && MlfqReadyQueues[Level].Count == 0)
                Level++;
            Table.Switch.NoteHostLevel(Level < MlfqLevels ? Level : -1);
        }

        private bool HasReadyThread(Queue<int>[] ReadyQueues, int Level) => ReadyQueues[Level].Count != 0 || GuestThreads?.HasReadyAt(Level) == true;

        // A level has threads in the queue and in the ring of the guest. Which goes first changes with every dispatch.
        private bool _guestTurn;

        private bool TryTakeReadyThread(Queue<int> ReadyQueue, HashSet<int> InQueue, int Level, out EmulatedThread Thread)
        {
            if (GuestThreads?.HasReadyAt(Level) != true)
                return TryDequeueLevel(ReadyQueue, InQueue, out Thread);

            _guestTurn = !_guestTurn;
            return (_guestTurn && GuestThreads.TryTake(Level, out Thread))
                || TryDequeueLevel(ReadyQueue, InQueue, out Thread)
                || GuestThreads.TryTake(Level, out Thread);
        }

        // The thread has no processor yet, so its whole state is in Context.
        private bool TryStartFromSaveArea(EmulatedThread Next)
        {
            if (GuestThreads is not { On: true } Table || Next.Place == 0 || Next.Context == null || (Next.Context.RFLAGS & TrapFlag) != 0
                || Guest.NeedsLiveRegisters(Next))
                return false;

            EnterSwitchedContext(Next);
            LoadDebugRegisters(Next.Context);
            return Table.TryStart(Next);
        }

        private const ulong TrapFlag = 1UL << 8;

        internal bool StartedFromSaveArea => Worker.StartedFromSaveArea;

        // The one place where a worker's thread changes during its slice.
        GuestRunEnd IGuestThreadHost.ProcessorSwitched(GuestProcessor Processor, int Place, bool AtPick)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            SchedulerWorker Self = Worker;
            EmulatedThread Left = Self.DispatchedThread;
            EmulatedThread Entered = GuestThreads!.ThreadAt(Place);
            Self.ThreadChanged = true;
            if (Left != null)
            {
                Self.DispatchedThread = null;
                DispatchedThreads--;
                if (!ReferenceEquals(Left, Entered) && Left.HostWorker == Self.Index)
                {
                    Left.HostWorker = -1;
                    if (Left.State == EmulatedThreadState.Running)
                        Left.NoteParkedInGuest();
                }
            }

            GuestRunEnd End = GuestRunEnd.Ordinary;
            if (Entered != null && AtPick)
            {
                if (Entered.State == EmulatedThreadState.Terminated)
                {
                    End = GuestRunEnd.ThreadEnded;
                }
                else
                {
                    GuestThreads.GiveBackUnstarted(Entered);
                    Entered = null;
                }
            }

            GuestThreads.Switch.MoveProcessor(Processor, Left?.ThreadId ?? 0, Entered?.ThreadId ?? 0);
            if (Entered != null)
            {
                ForgetGuestDeadline(Entered);
                Self.DispatchedThread = Entered;
                DispatchedThreads++;
                Entered.HostWorker = Self.Index;
                if (Entered.State != EmulatedThreadState.Terminated)
                    Entered.State = Entered.SuspendCount > 0 ? EmulatedThreadState.Suspended : EmulatedThreadState.Running;
                Self.SliceStart = _wallClock.ElapsedTicks - GuestThreads.TakeCounts(Entered);
                AddToWakeScan(Entered);
            }
            else
            {
                End = GuestRunEnd.NoThread;
            }

            Self.CurrentThreadId = Entered == null ? -1 : (int)Entered.ThreadId;
            Self.CurrentThreadCache = Entered;
            PulseParkWaiters();
            return End;
        }

        void IGuestThreadHost.WakeWorkers(int Count)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            int Wanted = Math.Min(Count + LongQueuedThreads.Count, IdleWorkers);
            while (ComingWorkers < Wanted)
                WakeIdleWorker();
        }

        void IGuestThreadHost.SwitchFailed(string Reason)
        {
            GuestThreads!.Failed = true;
            Utils.LogError($"[Scheduler] {Reason}");
            MarkGuestEnded();
        }
    }
}
