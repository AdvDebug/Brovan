using System;
using System.Collections.Generic;
using System.Threading;

namespace Brovan.Core.Emulation.OS.Windows
{
    // Generation is read without KernelLock.
    internal interface IPendingIoSource
    {
        long Generation { get; }
    }

    internal abstract class PendingIoRequest : ParkedIoRequest
    {
        internal WinPendingIo Io;
        internal ulong Information;

        internal override WinFile File => Io.File;

        internal abstract bool TryProgress(BinaryEmulator Instance);

        internal virtual IPendingIoSource WaitsOn => null;

        internal virtual bool TryEndWithoutWaiting() => false;

        // NT queues some requests behind earlier ones of the same kind.
        internal virtual void Claim(ulong Stamp)
        {
        }

        internal virtual bool IsClaimed(ulong Stamp) => false;

        // NT gives a request that failed without pending no APC and no completion packet, unless this is true.
        internal virtual bool ReportsFailureWithoutPending => false;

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

    // The scheduler polls these, because data from another process does not wake this one.
    internal sealed class PendingIoQueue
    {
        private sealed class Watch
        {
            internal IPendingIoSource Source;
            internal long Seen;
            internal int Waiting;
            internal bool Moved;
        }

        private readonly List<PendingIoRequest> Pending = new List<PendingIoRequest>();
        private Watch[] Watches = Array.Empty<Watch>();
        private int EveryPass;
        private ulong Pass;

        internal int Count => Pending.Count;

        // Read without KernelLock.
        internal bool IsDue
        {
            get
            {
                if (Volatile.Read(ref EveryPass) != 0)
                    return true;

                foreach (Watch Watched in Volatile.Read(ref Watches))
                {
                    if (Volatile.Read(ref Watched.Waiting) != 0 && Watched.Source.Generation != Volatile.Read(ref Watched.Seen))
                        return true;
                }

                return false;
            }
        }

        // Before is the generation from before the first try, so a change since then is not lost.
        private void Add(PendingIoRequest Request, long Before)
        {
            Request.Io.Event?.MarkKept();
            Pending.Add(Request);
            IPendingIoSource Source = Request.WaitsOn;
            if (Source == null)
            {
                Volatile.Write(ref EveryPass, EveryPass + 1);
                return;
            }

            Watch Watched = FindWatch(Source);
            if (Watched == null)
            {
                Watched = new Watch { Source = Source, Seen = Before };
                Watch[] Grown = new Watch[Watches.Length + 1];
                Watches.CopyTo(Grown, 0);
                Grown[^1] = Watched;
                Volatile.Write(ref Watches, Grown);
            }

            else if (Before < Watched.Seen)
            {
                Volatile.Write(ref Watched.Seen, Before);
            }

            Volatile.Write(ref Watched.Waiting, Watched.Waiting + 1);
        }

        private void RemoveAt(int Index)
        {
            IPendingIoSource Source = Pending[Index].WaitsOn;
            Pending.RemoveAt(Index);
            if (Source == null)
                Volatile.Write(ref EveryPass, EveryPass - 1);
            else if (FindWatch(Source) is Watch Watched)
                Volatile.Write(ref Watched.Waiting, Watched.Waiting - 1);
        }

        private Watch FindWatch(IPendingIoSource Source)
        {
            foreach (Watch Watched in Watches)
            {
                if (ReferenceEquals(Watched.Source, Source))
                    return Watched;
            }

            return null;
        }

        // NT waits inside the call on a synchronous file, so the calling thread parks until the request ends.
        internal NTSTATUS Submit(BinaryEmulator Instance, PendingIoRequest Request)
        {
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
                Request.Report(Instance, false);
                return Request.Status;
            }

            if (Request.TryEndWithoutWaiting())
            {
                Request.Report(Instance, false);
                return Request.Status;
            }

            Add(Request, Before);

            if (Request.File.Synchronous)
                Instance.WinHelper.ParkForIoRequest(Request);

            return NTSTATUS.STATUS_PENDING;
        }

        internal void Poll(BinaryEmulator Instance)
        {
            if (Pending.Count == 0)
                return;

            foreach (Watch Watched in Watches)
            {
                long Generation = Watched.Source.Generation;
                Watched.Moved = Generation != Watched.Seen;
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

                if (Request.WaitsOn is IPendingIoSource Source && FindWatch(Source) is { Moved: false })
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

                RemoveAt(i--);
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

                RemoveAt(i--);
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
