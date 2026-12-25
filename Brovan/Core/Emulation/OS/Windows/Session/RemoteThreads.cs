using System.Numerics;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// Thread ends that cross between processes: those this process waits for, and those it owes to the processes that
    /// started its threads. Everything but End runs under KernelLock.
    /// </summary>
    internal sealed class RemoteThreads
    {
        private readonly BinaryEmulator Instance;

        private readonly List<WinRemoteThread> Running = new List<WinRemoteThread>();
        private RemoteThreadTable Own;
        private uint SeenChanges;
        private long SeenLatches;

        // Under SchedulerLock.
        private readonly Dictionary<ulong, RemoteThreadTable> Starters = new Dictionary<ulong, RemoteThreadTable>();

        private ulong Rings;

        internal RemoteThreads(BinaryEmulator Instance) => this.Instance = Instance;

        internal ThreadTicket InitialThread { get; set; }

        internal bool IsDue => Volatile.Read(ref Rings) != 0 || SeenLatches != RemoteGuestProcess.LatchCount
            || (Running.Count != 0 && (SeenChanges != (Own?.Changes ?? 0) || GuestSession.OwnSlot < 0));

        internal bool TryReserve(out ThreadTicket Ticket)
        {
            Own ??= RemoteThreadTable.Create();
            if (Own != null && Own.TryReserve(out Ticket))
                return true;

            Ticket = default;
            Utils.LogError("[RemoteThreads] No entry is free for the end of a thread in another process.");
            return false;
        }

        internal void Cancel(in ThreadTicket Ticket) => Own?.Free(Ticket);

        internal bool Knows(uint ThreadId) => Running.Exists(Thread => Thread.ThreadId == ThreadId);

        internal WinRemoteThread Open(RemoteGuestProcess Process, uint ThreadId, in ThreadTicket Ticket)
        {
            WinRemoteThread Thread = new WinRemoteThread(Process, ThreadId, Own, Ticket);
            Running.Add(Thread);
            return Thread;
        }

        internal bool TryAttach(in ThreadTicket Ticket)
        {
            if (Ticket.IsNone || Starters.ContainsKey(Ticket.Holder))
                return true;

            RemoteThreadTable Table = RemoteThreadTable.Open(Ticket.Holder);
            if (Table == null)
                return false;

            using RankedLock.Scope StateScope = Instance.SchedulerLock.EnterScope();
            foreach (KeyValuePair<ulong, RemoteThreadTable> Each in Starters)
            {
                if (!GuestSession.MayHolderBeAlive(Each.Key) && Starters.Remove(Each.Key))
                    Each.Value.Dispose();
            }

            Starters.Add(Ticket.Holder, Table);
            return true;
        }

        // Under SchedulerLock, where a thread end is published.
        internal void End(EmulatedThread Thread, in ThreadTicket Ticket, uint ExitCode)
        {
            if (Ticket.IsNone || !Starters.TryGetValue(Ticket.Holder, out RemoteThreadTable Table))
                return;

            NtQueryInformationThread.BasicInformation Last = NtQueryInformationThread.BasicInformation.Of(Instance, Thread) with { ExitStatus = ExitCode, Teb = 0 };
            if (Table.TryWriteEnd(Ticket, Last) && (uint)Ticket.Slot < GuestSession.SlotCount)
                Interlocked.Or(ref Rings, GuestSession.MaskOf(Ticket.Slot));
        }

        // Before the exit of the process can be seen.
        internal void EndAll(uint ExitCode)
        {
            using (Instance.SchedulerLock.EnterScope())
            {
                if (Starters.Count == 0)
                    return;

                foreach (EmulatedThread Thread in Instance.Threads.Values)
                {
                    if (Thread != null && Thread.State != EmulatedThreadState.Terminated)
                        End(Thread, TicketOf(Thread), ExitCode);
                }
            }

            // No pass follows that rings, and the exit commit can come much later.
            RingStarters();
        }

        private void RingStarters()
        {
            for (ulong Due = Interlocked.Exchange(ref Rings, 0); Due != 0; Due &= Due - 1)
                SessionPump.Ring(BitOperations.TrailingZeroCount(Due));
        }

        internal ThreadTicket TicketOf(EmulatedThread Thread)
            => Thread.ThreadId == Instance.WinHelper.InitialThreadId ? InitialThread : WinEmulatedThread.TryGetState(Thread)?.StarterTicket ?? default;

        internal void Service()
        {
            RingStarters();

            // Read before the ends are, so an end that comes later is due again.
            long Latches = RemoteGuestProcess.LatchCount;
            bool ProcessEnded = Latches != SeenLatches;
            SeenLatches = Latches;
            SeenChanges = Own?.Changes ?? 0;

            for (int i = Running.Count - 1; i >= 0; i--)
            {
                WinRemoteThread Thread = Running[i];

                // Nothing watches the session for a process without a slot.
                if (GuestSession.OwnSlot < 0)
                    _ = Thread.Process.HasExited;

                if (!Thread.HasEnded)
                    continue;

                Running.RemoveAt(i);
                Thread.SignalEnded();
                Instance.WakeWaitersForObject(Thread);
            }

            if (!ProcessEnded)
                return;

            foreach (WinProcess Process in Instance.WinHelper.WinProcesses)
            {
                if (Process.Remote is { EndLatched: true, EndObject.TargetedBy.Count: > 0 } Remote)
                    Instance.WakeWaitersForObject(Remote.EndObject);
            }
        }

        internal void Close()
        {
            using RankedLock.Scope StateScope = Instance.SchedulerLock.EnterScope();
            Own?.Dispose();
            foreach (RemoteThreadTable Table in Starters.Values)
                Table.Dispose();
            Starters.Clear();
        }
    }
}
