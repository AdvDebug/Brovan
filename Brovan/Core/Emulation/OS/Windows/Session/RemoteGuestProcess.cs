using System.Buffers.Binary;
using System.Diagnostics;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// A guest process living in another emulator. Nothing of its address space exists on this side, so every
    /// operation is carried out by that emulator through the session mailbox.
    /// </summary>
    public sealed class RemoteGuestProcess
    {
        private const uint StillActive = 0x103;

        // A host that ended without publishing a code ended abnormally, and success is not its answer.
        internal const uint AbnormalExitCode = (uint)NTSTATUS.STATUS_UNSUCCESSFUL;
        private const int ProbeIntervalMilliseconds = 50;

        private static readonly List<RemoteGuestProcess> Live = new List<RemoteGuestProcess>();
        private static long _latches;

        private Process Host;
        private DateTime? HostStart;
        private readonly BinaryEmulator Owner;

        // Changes under Live.
        private bool Detached;

        private RemoteGuestProcess(uint ProcessId, in MemberIncarnation Incarnation, long Cell, Process Host, BinaryEmulator Owner, ulong PebAddress,
            ulong ProcessParameters)
        {
            this.ProcessId = ProcessId;
            this.Incarnation = Incarnation;
            this.Cell = Cell;
            this.Host = Host;
            this.Owner = Owner;
            this.PebAddress = PebAddress;
            this.ProcessParameters = ProcessParameters;
            HostStart = ReadStartTime(Host);
            EndObject = new RemoteProcessEndObject(this);
        }

        private static DateTime? ReadStartTime(Process Host)
        {
            if (Host == null)
                return null;

            try
            {
                Host.Refresh();
                return Host.StartTime;
            }
            catch (Exception Error) when (Error is InvalidOperationException || Error is System.ComponentModel.Win32Exception || Error is NotSupportedException)
            {
                return null;
            }
        }

        internal uint ProcessId { get; }

        internal MemberIncarnation Incarnation { get; }

        internal ulong PebAddress { get; }

        internal ulong ProcessParameters { get; }

        internal uint ExitCode { get; private set; } = StillActive;

        internal bool HasExited => Exited || Refresh();

        // Reads the latch and nothing else, so a caller under KernelLock can use it. HasExited can read the session.
        internal bool EndLatched => Exited;

        internal static long LatchCount => Interlocked.Read(ref _latches);

        internal static bool AnyLive
        {
            get
            {
                lock (Live)
                    return Live.Count != 0;
            }
        }

        // The watcher finds an end and bumps, and a process without a session slot has none.
        internal static int DelayMs => GuestSession.OwnSlot < 0 && AnyLive ? HostWorkDelay.Tick : HostWorkDelay.Quiet;

        internal readonly RemoteProcessEndObject EndObject;

        internal SharedElement WaitElement => SharedElement.Process(Incarnation, GuestSession.CellIndex(Volatile.Read(ref Cell)));

        // The exit code is stored before this flag, so a reader that sees the flag sees the code with it.
        private volatile bool Exited;

        private int Latching;

        private int _terminateSent;

        private readonly object HostSync = new();
        private bool HostReleased;

        private long Cell;

        private long NextProbeTick;
        private long BusyUntilTick;
        private ulong ProbedEpoch = ulong.MaxValue;
        private long ProbedGeneration = -1;

        /// <summary>
        /// Builds the handle to a guest process running in another emulator.
        /// </summary>
        /// <param name="Cell">Exit cell the handle takes over, or <see cref="GuestSession.NoCell"/>.</param>
        /// <param name="Host">Host process of the emulator running it, only when it is known to be that member.</param>
        internal static RemoteGuestProcess Adopt(uint ProcessId, in MemberIncarnation Incarnation, long Cell, Process Host, BinaryEmulator Owner, ulong PebAddress,
            ulong ProcessParameters)
        {
            RemoteGuestProcess Process = TakeDetached(Incarnation);
            if (Process != null)
            {
                Process.Attach(Cell, Host);
            }
            else
            {
                Process = new RemoteGuestProcess(ProcessId, Incarnation, Cell, Host, Owner, PebAddress, ProcessParameters);
                lock (Live)
                    Live.Add(Process);
            }

            GuestSession.WatchHostExit(Host);

            // Recheck exits that raced with registration.
            GuestSession.WatchMembersAgain();
            return Process;
        }

        private static RemoteGuestProcess TakeDetached(in MemberIncarnation Incarnation)
        {
            lock (Live)
            {
                foreach (RemoteGuestProcess Kept in Live)
                {
                    if (!Kept.Detached || Kept.Incarnation != Incarnation)
                        continue;

                    Kept.Detached = false;
                    return Kept;
                }
            }

            return null;
        }

        private void Attach(long Opened, Process Pinned)
        {
            lock (HostSync)
            {
                Host = Pinned;
                HostStart = ReadStartTime(Pinned);
                HostReleased = false;
            }

            GuestSession.QueueCellRelease(Interlocked.Exchange(ref Cell, Opened));

            // The end frees the cell once, and it can be latched before the cell is here.
            if (Exited)
                GuestSession.QueueCellRelease(Interlocked.Exchange(ref Cell, GuestSession.NoCell));
        }

        // NT keeps a process object for a wait that began on a handle to it. The watcher keeps this one until its end,
        // with no cell and no host, and the next handle to the same incarnation takes it again.
        internal void Detach()
        {
            lock (Live)
                Detached = true;

            GuestSession.QueueCellRelease(Interlocked.Exchange(ref Cell, GuestSession.NoCell));

            lock (HostSync)
            {
                if (HostReleased)
                    return;

                HostReleased = true;
                Host?.Dispose();
            }
        }

        // Ends the watch with no latch. Only for a detached object that no wait names, because a wait on it would never end.
        internal void Unwatch()
        {
            lock (Live)
            {
                if (Detached)
                    Live.Remove(this);
            }
        }

        // The handle to a process whose end was known when the handle arrived, so nothing watches it.
        internal static RemoteGuestProcess AdoptEnded(uint ProcessId, in MemberIncarnation Incarnation, uint ExitCode, BinaryEmulator Owner, ulong PebAddress,
            ulong ProcessParameters)
        {
            RemoteGuestProcess Process = new RemoteGuestProcess(ProcessId, Incarnation, GuestSession.NoCell, null, Owner, PebAddress, ProcessParameters);
            Process.ExitCode = ExitCode;
            Process.Latching = 1;
            Process.Exited = true;
            Process.EndObject.SignalEnded();
            return Process;
        }

        // A member that is only asked a question. Nothing watches it, so it takes no exit cell.
        internal static RemoteGuestProcess ForQuery(uint ProcessId, in MemberIncarnation Incarnation, BinaryEmulator Owner) =>
            new RemoteGuestProcess(ProcessId, Incarnation, GuestSession.NoCell, null, Owner, 0, 0);

        internal static bool TryPollLive(bool Force)
        {
            RemoteGuestProcess[] Snapshot;

            lock (Live)
            {
                if (Live.Count == 0)
                    return true;

                Snapshot = Live.ToArray();
            }

            bool Complete = true;
            foreach (RemoteGuestProcess Process in Snapshot)
            {
                if (!Process.Refresh(Force) && Environment.TickCount64 < Process.BusyUntilTick)
                    Complete = false;
            }

            return Complete;
        }

        private bool Refresh(bool Force = false)
        {
            if (Exited)
                return true;

            long Now = Environment.TickCount64;
            ulong Epoch = GuestSession.Observed.Epoch;
            long Generation = GuestSession.HostExitGeneration;
            if (!Force && (Now < BusyUntilTick || (Epoch == ProbedEpoch && Generation == ProbedGeneration && Now < NextProbeTick)))
                return false;

            NextProbeTick = Now + (SessionPump.CanWait(SessionPump.AnySlot) ? SessionPump.BackstopMilliseconds : ProbeIntervalMilliseconds);

            MemberEnd End = GuestSession.ReadEnd(Incarnation, Volatile.Read(ref Cell), out uint Code);
            if (End == MemberEnd.Busy)
            {
                BusyUntilTick = Now + ProbeIntervalMilliseconds;
                return false;
            }

            ProbedEpoch = Epoch;
            ProbedGeneration = Generation;
            if (End == MemberEnd.Running)
                return false;

            if (End == MemberEnd.Ended && !TryReadHostExit(out Code))
                return false;

            if (Interlocked.Exchange(ref Latching, 1) != 0)
                return Exited;

            ExitCode = Code;
            Exited = true;
            Interlocked.Increment(ref _latches);
            EndObject.SignalEnded();
            Owner?.WakeSignal.Bump();

            lock (Live)
                Live.Remove(this);

            GuestSession.ReleaseCell(Interlocked.Exchange(ref Cell, GuestSession.NoCell));

            SessionPump.PulseDeliveries();
            return true;
        }

        private bool TryReadHostExit(out uint Code)
        {
            Code = AbnormalExitCode;

            lock (HostSync)
            {
                if (Host == null || HostReleased)
                    return true;

                try
                {
                    if (Host.HasExited)
                    {
                        Code = unchecked((uint)Host.ExitCode);
                        return true;
                    }

                    // A host id that now names another process means the host ended.
                    return HostStart != null && ReadStartTime(Host) != HostStart;
                }
                catch (Exception Error) when (Error is InvalidOperationException || Error is NotSupportedException || Error is System.ComponentModel.Win32Exception)
                {
                    return true;
                }
            }
        }

        /// <summary>
        /// Killing the host process leaves the guest no chance to shut down, so that is the fallback, not the path.
        /// </summary>
        internal NTSTATUS Terminate(uint ExitCode)
        {
            // NT: a process that is ending or has ended answers STATUS_PROCESS_IS_TERMINATING, and the first exit status stays.
            if (HasExited || Interlocked.CompareExchange(ref _terminateSent, 1, 0) != 0)
                return NTSTATUS.STATUS_PROCESS_IS_TERMINATING;

            if (GuestSession.RequestTerminate(Incarnation, ExitCode, out bool AlreadyEnding))
                return AlreadyEnding ? NTSTATUS.STATUS_PROCESS_IS_TERMINATING : NTSTATUS.STATUS_SUCCESS;

            lock (HostSync)
            {
                if (Host == null || HostReleased || HostStart == null || ReadStartTime(Host) != HostStart)
                {
                    Volatile.Write(ref _terminateSent, 0);
                    return NTSTATUS.STATUS_INVALID_CID;
                }

                try
                {
                    Host.Kill();
                    return NTSTATUS.STATUS_SUCCESS;
                }
                catch (Exception Ex)
                {
                    Volatile.Write(ref _terminateSent, 0);
                    Utils.LogError($"[RemoteGuestProcess] Failed to stop host process {ProcessId}: {Ex.Message}");
                    return NTSTATUS.STATUS_ACCESS_DENIED;
                }
            }
        }

        internal static NTSTATUS StatusOf(MailboxOutcome Outcome, NTSTATUS Answered) => Outcome switch
        {
            MailboxOutcome.Answered => Answered,
            MailboxOutcome.TooLarge => NTSTATUS.STATUS_INVALID_PARAMETER,
            MailboxOutcome.TargetGone => NTSTATUS.STATUS_INVALID_CID,
            MailboxOutcome.TimedOut => NTSTATUS.STATUS_IO_TIMEOUT,
            _ => NTSTATUS.STATUS_NOT_SUPPORTED,
        };
    }
}
