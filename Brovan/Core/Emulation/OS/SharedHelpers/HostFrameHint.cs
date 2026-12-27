using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using System.Threading;
using Brovan.Android;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    internal sealed class HostFrameHint : IDisposable
    {
        private struct Member
        {
            public int Thread;
            public long UsedNs;
        }

        // The rate a guest reads from a host that Brovan cannot ask for its display rate.
        private const long TargetNs = 1_000_000_000L / 60;
        private const int MostRefusals = 2;

        internal static bool Enabled = true;

        // Taken last. The holder calls only the host.
        private readonly object Sync = new();
        private readonly List<Member> Members = new();
        private readonly PeriodicStats Stats;
        private IntPtr Session;
        private bool MembersChanged;
        private bool Disposed;
        private long LastFrame;
        private int Refusals;
        private long Sessions;
        private long Reports;
        private long LateReports;

        private HostFrameHint()
        {
            Stats = new PeriodicStats("BROVAN_FRAME_HINT_STATS", "Frame hint:", Describe);
        }

        internal static HostFrameHint CreateForHost() =>
            Enabled && AndroidHost.IsActive && AndroidFrameHint.IsSupported ? new HostFrameHint() : null;

        internal void Join()
        {
            int Thread = AndroidFrameHint.CurrentThread;
            lock (Sync)
            {
                Members.Add(new Member { Thread = Thread, UsedNs = AndroidFrameHint.ProcessorTimeNs(Thread) });
                MembersChanged = true;
            }
        }

        internal void Leave()
        {
            int Thread = AndroidFrameHint.CurrentThread;
            lock (Sync)
            {
                Members.RemoveAll(Joined => Joined.Thread == Thread);
                MembersChanged = true;
            }
        }

        internal void NoteFrame()
        {
            // Two windows can present at the same time. One report covers both.
            if (!Monitor.TryEnter(Sync))
                return;

            try
            {
                if (Disposed || Refusals >= MostRefusals || Members.Count == 0)
                    return;

                long Now = Stopwatch.GetTimestamp();
                long PassedNs = LastFrame == 0 ? 0 : (long)Stopwatch.GetElapsedTime(LastFrame, Now).TotalNanoseconds;
                LastFrame = Now;
                long UsedNs = TakeUsedTime();

                if (MembersChanged && !TryOpenSession())
                    return;
                if (PassedNs <= 0)
                    return;

                // Members that ran side by side used more than one frame has, and the frame can still be on time.
                long WorkNs = Math.Clamp(UsedNs, 1, PassedNs);
                AndroidFrameHint.Report(Session, WorkNs);

                Reports++;
                if (WorkNs > TargetNs)
                    LateReports++;
                if (Stats.Enabled)
                    Stats.Tick();
            }
            finally
            {
                Monitor.Exit(Sync);
            }
        }

        public void Dispose()
        {
            lock (Sync)
            {
                Disposed = true;
                CloseSession();
            }
        }

        private long TakeUsedTime()
        {
            long Used = 0;
            for (int i = 0; i < Members.Count; i++)
            {
                Member Joined = Members[i];
                long Total = AndroidFrameHint.ProcessorTimeNs(Joined.Thread);
                Used += Math.Max(0, Total - Joined.UsedNs);
                Joined.UsedNs = Total;
                Members[i] = Joined;
            }

            return Used;
        }

        // A member can end between the list and the call, so one refusal is not the answer of the host.
        private bool TryOpenSession()
        {
            CloseSession();

            Span<int> Threads = stackalloc int[Math.Min(Members.Count, 64)];
            for (int i = 0; i < Threads.Length; i++)
                Threads[i] = Members[i].Thread;

            Session = AndroidFrameHint.Open(Threads, TargetNs);
            if (Session == IntPtr.Zero)
            {
                if (++Refusals == MostRefusals)
                    Utils.LogError("[FrameHint] Android refused the performance hint, so the clock stays as Android sets it.");
                return false;
            }

            Sessions++;
            MembersChanged = false;
            return true;
        }

        private void CloseSession()
        {
            if (Session == IntPtr.Zero)
                return;

            AndroidFrameHint.Close(Session);
            Session = IntPtr.Zero;
        }

        private void Describe(StringBuilder Text) =>
            Text.Append($" sessions={Sessions} refusals={Refusals} members={Members.Count} reports={Reports} late={LateReports}");
    }
}
