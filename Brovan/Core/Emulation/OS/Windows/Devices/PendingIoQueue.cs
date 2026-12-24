using System;
using System.Collections.Generic;
using System.Threading;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal interface IPendingIoSource
    {
        // Read without KernelLock, unless the source rings. A source that does not ring bumps after it moved this.
        long Generation { get; }

        // A change rings the doorbell of a process whose request marked itself. The source can lie in memory that is only safe to
        // read under KernelLock.
        bool RingsDoorbell => false;
    }

    internal abstract class PendingIoRequest : ParkedIoRequest
    {
        internal WinPendingIo Io;
        internal ulong Information;

        internal override WinFile File => Io.File;

        internal abstract bool TryProgress(BinaryEmulator Instance);

        internal virtual IPendingIoSource WaitsOn => null;

        internal PendingIoQueue.Watch Watched;

        // For a source that rings. True when the mark was gone, so a change can have come before this one.
        internal virtual bool MarkWaiting() => false;

        internal virtual bool TryEndWithoutWaiting() => false;

        // NT queues some requests behind earlier ones of the same kind.
        internal virtual void Claim(ulong Stamp)
        {
        }

        internal virtual bool IsClaimed(ulong Stamp) => false;

        // NT gives a request that failed without pending no APC and no completion packet, unless this is true.
        internal virtual bool ReportsFailureWithoutPending => false;

        internal virtual bool AlwaysPends => false;

        // NT waits inside the call on a synchronous file.
        internal virtual bool WaitsInCall => File.Synchronous;

        protected virtual void Ended()
        {
        }

        protected virtual void Finishing()
        {
        }

        internal void End(NTSTATUS Result, ulong Bytes)
        {
            Finish(Result);
            Information = Bytes;
            Ended();
        }

        internal static WinPendingIo CreateIo(BinaryEmulator Instance, WinFile File, WinEvent? Event, ulong ApcRoutine, ulong ApcContext, ulong IoStatusBlock)
            => new WinPendingIo(File, Instance.CurrentThreadId, Event, ApcRoutine, ApcContext, IoStatusBlock);

        internal void Report(BinaryEmulator Instance, bool Pended)
        {
            Finishing();

            bool Failed = ((uint)Status >> 30) == 3;
            if (!Pended && Failed && !ReportsFailureWithoutPending)
                return;

            Instance.WinHelper.CompletePendingIo(in Io, Status, Information, Pended || !Failed, Pended);

            if (Pended)
            {
                Io.Event?.ReleaseKept();
                Instance.WakeSignal.Bump();
            }
        }
    }

    // Requests that the scheduler tries again, each pass or when the source they wait on moved.
    internal sealed class PendingIoQueue
    {
        internal sealed class Watch
        {
            internal IPendingIoSource Source;
            internal long Seen;
            internal int Waiting;
            internal bool Moved;
        }

        private readonly List<PendingIoRequest> Pending = new List<PendingIoRequest>();
        private readonly Dictionary<IPendingIoSource, Watch> Watches = new Dictionary<IPendingIoSource, Watch>(ReferenceEqualityComparer.Instance);
        private readonly Stack<Watch> Spare = new Stack<Watch>();

        // The watches of the sources that do not ring. They stay for the next request.
        private Watch[] Polled = Array.Empty<Watch>();
        private int EveryPass;
        private int WaitForRing;
        private readonly AnnouncedWork FullTry = new("pending I/O");
        private bool MissedRing;
        private ulong Pass;

        internal int Count => Pending.Count;

        // Read without KernelLock.
        internal int DelayMs
        {
            get
            {
                bool Rings = Volatile.Read(ref WaitForRing) != 0;
                if (Volatile.Read(ref EveryPass) != 0 || (Rings && Volatile.Read(ref MissedRing)))
                    return HostWorkDelay.Due;

                foreach (Watch Watched in Volatile.Read(ref Polled))
                {
                    if (Volatile.Read(ref Watched.Waiting) != 0 && Watched.Source.Generation != Volatile.Read(ref Watched.Seen))
                        return HostWorkDelay.Due;
                }

                return Rings ? FullTry.RetryInMs : HostWorkDelay.Quiet;
            }
        }

        // For a change that a host thread of this process saw. The source has moved its generation before.
        internal void Ring(WakeSignal Wake)
        {
            Volatile.Write(ref MissedRing, true);
            Wake.Bump();
        }

        private bool IsFullTryDue => Volatile.Read(ref WaitForRing) != 0 && FullTry.RetryInMs == HostWorkDelay.Due;

        // Before is the generation from before the first try, so a change since then is not lost.
        private void Add(BinaryEmulator Instance, PendingIoRequest Request, long Before)
        {
            Request.Io.Event?.MarkKept();
            Pending.Add(Request);
            IPendingIoSource Source = Request.WaitsOn;
            if (Source == null)
            {
                Volatile.Write(ref EveryPass, EveryPass + 1);
                return;
            }

            if (!Watches.TryGetValue(Source, out Watch Watched))
            {
                Watched = Source.RingsDoorbell && Spare.TryPop(out Watch Old) ? Old : new Watch();
                Watched.Source = Source;
                Watched.Seen = Before;
                Watches.Add(Source, Watched);
                if (!Source.RingsDoorbell)
                    Volatile.Write(ref Polled, [.. Polled, Watched]);
            }
            else if (Before < Watched.Seen)
            {
                Volatile.Write(ref Watched.Seen, Before);
            }

            Request.Watched = Watched;
            Volatile.Write(ref Watched.Waiting, Watched.Waiting + 1);
            if (!Source.RingsDoorbell)
                return;

            if (WaitForRing == 0)
                FullTry.BeginTry(Instance.WakeSignal);
            Volatile.Write(ref WaitForRing, WaitForRing + 1);

            // A change from before the mark rang nobody.
            Request.MarkWaiting();
            if (Source.Generation != Before)
            {
                Volatile.Write(ref MissedRing, true);
                Instance.WakeSignal.Bump();
            }
        }

        private void RemoveAt(int Index)
        {
            Watch Watched = Pending[Index].Watched;
            Pending[Index].Watched = null;
            Pending.RemoveAt(Index);
            if (Watched == null)
            {
                Volatile.Write(ref EveryPass, EveryPass - 1);
                return;
            }

            Volatile.Write(ref Watched.Waiting, Watched.Waiting - 1);
            if (!Watched.Source.RingsDoorbell)
                return;

            Volatile.Write(ref WaitForRing, WaitForRing - 1);
            if (Watched.Waiting != 0)
                return;

            Watches.Remove(Watched.Source);
            Watched.Source = null;
            Watched.Moved = false;
            Spare.Push(Watched);
        }

        // The calling thread parks until a request ends that waits inside the call.
        internal NTSTATUS Submit(BinaryEmulator Instance, PendingIoRequest Request)
        {
            Request.File.StartRequest();
            long Before = Request.WaitsOn?.Generation ?? 0;
            ulong Stamp = ++Pass;
            PipeRequest Writer = Request as PipeRequest;
            int ReaderIndex = -1;
            for (int i = 0; i < Pending.Count; i++)
            {
                Pending[i].Claim(Stamp);
                if (Writer != null && Writer.WritesTo(Pending[i]))
                    ReaderIndex = i;
            }

            bool Queued = Request.IsClaimed(Stamp);
            bool Done = !Queued && Request.TryProgress(Instance);
            if (ReaderIndex >= 0 && Writer.Offset > 0)
            {
                PendingIoRequest Reader = Pending[ReaderIndex];
                if (Instance.WinHelper.IsPendingIoLive(in Reader.Io))
                {
                    Done = PipeIo.ProgressPair(Instance, Writer, Reader);
                    if (Reader.Completed)
                    {
                        RemoveAt(ReaderIndex);
                        Reader.Report(Instance, true);
                    }
                }
            }

            if (Done)
            {
                if (Request.AlwaysPends)
                    Request.Io.Event?.MarkKept();

                Request.Report(Instance, Request.AlwaysPends);
                return Request.AlwaysPends && !Request.File.Synchronous ? NTSTATUS.STATUS_PENDING : Request.Status;
            }

            if (Request.TryEndWithoutWaiting())
            {
                Request.Report(Instance, false);
                return Request.Status;
            }

            Add(Instance, Request, Before);

            if (Request.WaitsInCall)
                Instance.WinHelper.ParkForIoRequest(Request);

            return NTSTATUS.STATUS_PENDING;
        }

        internal void Poll(BinaryEmulator Instance)
        {
            if (Pending.Count == 0)
                return;

            bool TryAll = IsFullTryDue;
            if (TryAll)
                FullTry.BeginTry(Instance.WakeSignal);
            Volatile.Write(ref MissedRing, false);

            // A ring can take a mark after its change was seen, so a request without its mark is tried even when nothing moved.
            foreach (PendingIoRequest Request in Pending)
            {
                if (Request.Watched is { } Marked && Request.MarkWaiting())
                    Marked.Moved = true;
            }

            foreach (Watch Watched in Watches.Values)
            {
                long Generation = Watched.Source.Generation;
                Watched.Moved |= Generation != Watched.Seen || (TryAll && Watched.Source.RingsDoorbell);
                Volatile.Write(ref Watched.Seen, Generation);
            }

            ulong Stamp = ++Pass;
            for (int i = 0; i < Pending.Count; i++)
            {
                PendingIoRequest Request = Pending[i];

                if (!Instance.WinHelper.IsPendingIoLive(in Request.Io))
                {
                    RemoveAt(i--);
                    Request.End(NTSTATUS.STATUS_CANCELLED, 0);
                    Request.Report(Instance, true);
                    continue;
                }

                if (Request.Watched is { Moved: false })
                    continue;

                if (Request.IsClaimed(Stamp))
                    continue;

                if (!Request.TryProgress(Instance))
                {
                    Request.Claim(Stamp);
                    continue;
                }

                RemoveAt(i--);
                Request.Report(Instance, true);
            }

            foreach (Watch Watched in Watches.Values)
                Watched.Moved = false;

            if (TryAll)
                FullTry.EndTry(Instance);
        }

        // The request behind one that leaves without a result can go on, and no change of the source says so.
        private void Abandon(BinaryEmulator Instance, int Index)
        {
            Watch Left = Pending[Index].Watched;
            RemoveAt(Index);
            if (Left?.Source is not { RingsDoorbell: true })
                return;

            Left.Moved = true;
            Volatile.Write(ref MissedRing, true);
            Instance.WakeSignal.Bump();
        }

        // A zero IoStatusBlock matches every request on the file, and a negative thread id matches every thread.
        internal int Cancel(BinaryEmulator Instance, WinFile File, ulong IoStatusBlock, int ThreadId)
        {
            int Cancelled = 0;
            for (int i = 0; i < Pending.Count; i++)
            {
                PendingIoRequest Request = Pending[i];
                if (!ReferenceEquals(Request.File, File))
                    continue;

                if (IoStatusBlock != 0 && Request.Io.IoStatusBlock != IoStatusBlock)
                    continue;

                if (ThreadId >= 0 && Request.Io.ThreadId != ThreadId)
                    continue;

                Abandon(Instance, i--);
                Request.End(NTSTATUS.STATUS_CANCELLED, 0);
                Request.Report(Instance, true);
                Cancelled++;
            }

            return Cancelled;
        }

        internal void CancelThread(BinaryEmulator Instance, int ThreadId)
        {
            for (int i = 0; i < Pending.Count; i++)
            {
                PendingIoRequest Request = Pending[i];
                if (Request.Io.ThreadId != ThreadId || WinSysHelper.CompletesToPort(in Request.Io))
                    continue;

                Abandon(Instance, i--);
                Request.End(NTSTATUS.STATUS_CANCELLED, 0);
                Request.Report(Instance, true);
            }
        }

        internal void CompleteFile(BinaryEmulator Instance, WinFile File, NTSTATUS Status)
        {
            for (int i = 0; i < Pending.Count; i++)
            {
                PendingIoRequest Request = Pending[i];
                if (!ReferenceEquals(Request.File, File))
                    continue;

                RemoveAt(i--);
                Request.End(Status, 0);
                Request.Report(Instance, true);
            }
        }
    }
}
