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

        internal static void PollLive(bool Force)
        {
            RemoteGuestProcess[] Snapshot;

            lock (Live)
            {
                if (Live.Count == 0)
                    return;

                Snapshot = Live.ToArray();
            }

            foreach (RemoteGuestProcess Process in Snapshot)
                Process.Refresh(Force);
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

        internal NTSTATUS ReadMemory(ulong Address, Span<byte> Destination, out int Read)
        {
            Read = 0;

            return Call(SessionOperation.ReadMemory, Address, 0, ReadOnlySpan<byte>.Empty, Destination, out Read, out _);
        }

        internal NTSTATUS WriteMemory(ulong Address, ReadOnlySpan<byte> Source, out ulong Written)
        {
            Written = 0;

            return Call(SessionOperation.WriteMemory, Address, 0, Source, Span<byte>.Empty, out _, out Written);
        }

        internal NTSTATUS QueryMemory(ulong Address, Span<byte> Destination)
        {
            NTSTATUS Status = Call(SessionOperation.QueryMemory, Address, 0, ReadOnlySpan<byte>.Empty, Destination, out int Length, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            return Length == Destination.Length ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_UNSUCCESSFUL;
        }

        internal NTSTATUS AllocateMemory(ulong Address, ulong RegionSize, uint AllocationType, uint Protect, NtAllocateVirtualMemory.AddressRequirements Requirements, out ulong AllocatedBase, out ulong AllocatedSize)
        {
            AllocatedBase = 0;
            AllocatedSize = 0;

            Span<byte> Request = stackalloc byte[32];
            BinaryPrimitives.WriteUInt32LittleEndian(Request, AllocationType);
            BinaryPrimitives.WriteUInt32LittleEndian(Request.Slice(4), Protect);
            BinaryPrimitives.WriteUInt64LittleEndian(Request.Slice(8), Requirements.Lowest);
            BinaryPrimitives.WriteUInt64LittleEndian(Request.Slice(16), Requirements.Highest);
            BinaryPrimitives.WriteUInt64LittleEndian(Request.Slice(24), Requirements.Alignment);

            Span<byte> Granted = stackalloc byte[8];
            NTSTATUS Result = Call(SessionOperation.AllocateMemory, Address, RegionSize, Request, Granted, out int GrantedLength, out AllocatedBase);

            if (Result != NTSTATUS.STATUS_SUCCESS)
                return Result;

            if (GrantedLength < Granted.Length)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            AllocatedSize = BinaryPrimitives.ReadUInt64LittleEndian(Granted);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal NTSTATUS FreeMemory(ulong Address, ulong RegionSize, uint FreeType, out ulong FreedBase, out ulong FreedSize)
        {
            FreedBase = 0;
            FreedSize = 0;

            Span<byte> Request = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(Request, FreeType);

            Span<byte> Freed = stackalloc byte[8];
            NTSTATUS Result = Call(SessionOperation.FreeMemory, Address, RegionSize, Request, Freed, out int FreedLength, out FreedBase);
            if (Result != NTSTATUS.STATUS_SUCCESS)
                return Result;

            if (FreedLength < Freed.Length)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            FreedSize = BinaryPrimitives.ReadUInt64LittleEndian(Freed);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal NTSTATUS ProtectMemory(ulong Address, ulong RegionSize, uint NewProtect, out ulong ProtectedBase, out ulong ProtectedSize, out uint OldProtect)
        {
            ProtectedBase = 0;
            ProtectedSize = 0;
            OldProtect = 0;

            Span<byte> Request = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(Request, NewProtect);

            Span<byte> Changed = stackalloc byte[12];
            NTSTATUS Result = Call(SessionOperation.ProtectMemory, Address, RegionSize, Request, Changed, out int ChangedLength, out ProtectedBase);
            if (Result != NTSTATUS.STATUS_SUCCESS)
                return Result;

            if (ChangedLength < Changed.Length)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            ProtectedSize = BinaryPrimitives.ReadUInt64LittleEndian(Changed);
            OldProtect = BinaryPrimitives.ReadUInt32LittleEndian(Changed.Slice(8));
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal NTSTATUS CreateThread(ulong StartRoutine, ulong Argument, in ThreadTicket Ticket, out uint ThreadId)
        {
            ThreadId = 0;

            Span<byte> Request = stackalloc byte[ThreadTicket.Bytes];
            Ticket.Write(Request);
            NTSTATUS Result = Call(SessionOperation.CreateThread, StartRoutine, Argument, Request, Span<byte>.Empty, out _, out ulong RemoteThreadId);
            if (Result == NTSTATUS.STATUS_SUCCESS)
                ThreadId = (uint)RemoteThreadId;

            return Result;
        }

        /// <summary>
        /// Releases a process that was created suspended, so its creator can inject before any guest code runs.
        /// </summary>
        /// <param name="ThreadId">The process refuses any thread but its initial one.</param>
        internal NTSTATUS ResumeInitialThread(uint ThreadId)
        {
            return Call(SessionOperation.ResumeProcess, ThreadId, 0, ReadOnlySpan<byte>.Empty, Span<byte>.Empty, out _, out _);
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

        private NTSTATUS Call(SessionOperation Operation, ulong Address, ulong Argument, ReadOnlySpan<byte> Input, Span<byte> Output, out int OutputLength,
            out ulong Result)
        {
            OutputLength = 0;
            Result = 0;

            MailboxOutcome Outcome = RemoteCalls.Send(Owner, this, Operation, Address, Argument, Input, Output, out NTSTATUS Status, out OutputLength,
                out Result);
            return StatusOf(Outcome, Status);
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
