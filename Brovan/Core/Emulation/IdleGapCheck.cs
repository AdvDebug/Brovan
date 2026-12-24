using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Threading;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation
{
    // Under SchedulerLock, apart from RetryFoundWork.
    internal sealed class IdleGapCheck
    {
        internal const int SleepLimitMs = 1000;

        private const int ReportIntervalMs = 10_000;

        // Environment.TickCount64 moves in steps of up to 16 ms on a Windows host.
        private const int ClockStepMs = 16;

        // A change can be seen before the bump that follows it, and a loaded host runs the thread that bumps late.
        private const int AnnounceMs = 50;

        private readonly PeriodicStats _log;
        private readonly Dictionary<string, (long Count, long LongestMs)> _gaps = new();
        private readonly string[] _clients;
        private readonly int[] _promised;
        private readonly int[] _now;
        private long _sleeps;
        private long _silentSleeps;

        private long _sleptFrom;
        private long _sleepEpoch;
        private bool _slept;

        private int _silentSleepWorker = -1;
        private long _elapsedMs;

        private IdleGapCheck(string[] Clients)
        {
            _clients = Clients;
            _promised = new int[Clients.Length];
            _now = new int[Clients.Length];
            _log = new PeriodicStats("BROVAN_IDLE_GAP_STATS", "Idle gaps:", Describe);
        }

        internal static IdleGapCheck? Open(IGuestEnvironment Guest)
        {
            IdleGapCheck Check = new(Guest.HostWorkNames);
            return Check._log.Enabled ? Check : null;
        }

        internal void BeginSleep(BinaryEmulator Instance, long Epoch)
        {
            Instance.Guest.HostWorkDelayMs(Instance, _promised);
            _sleepEpoch = Epoch;
            _sleptFrom = Stopwatch.GetTimestamp();
            _slept = true;
            _sleeps++;
        }

        internal void BeginPass(BinaryEmulator Instance, int Worker)
        {
            if (_silentSleepWorker == Worker)
                _silentSleepWorker = -1;
            if (!_slept)
                return;

            _slept = false;
            _log.ReportAfter(ReportIntervalMs);
            if (Instance.WakeSignal.Current != _sleepEpoch)
                return;

            _silentSleeps++;
            _elapsedMs = (long)Stopwatch.GetElapsedTime(_sleptFrom).TotalMilliseconds;
            _silentSleepWorker = Worker;
            Instance.Guest.HostWorkDelayMs(Instance, _now);
            for (int Client = 0; Client < _clients.Length; Client++)
            {
                if (_now[Client] == HostWorkDelay.Due && _promised[Client] > _elapsedMs + ClockStepMs)
                    CountUnlessAnnounced(Instance, _sleepEpoch, _elapsedMs, _clients[Client]);
            }
        }

        internal void WaitEnded(BinaryEmulator Instance, int Worker, string Wait)
        {
            if (_silentSleepWorker == Worker)
                CountUnlessAnnounced(Instance, _sleepEpoch, _elapsedMs, "wait " + Wait);
        }

        internal void FoundUnannounced(BinaryEmulator Instance, long ScannedEpoch, long SinceScanMs, string Found)
            => CountUnlessAnnounced(Instance, ScannedEpoch, SinceScanMs, "unannounced " + Found);

        // The try bumps itself, so only a bump from a host thread can be the announcement.
        internal void RetryFoundWork(BinaryEmulator Instance, long HostEpoch, string Name)
        {
            if (!SpinWait.SpinUntil(() => Instance.WakeSignal.HostCurrent != HostEpoch, AnnounceMs))
                Count("retry of " + Name, AnnouncedWork.RetryMilliseconds);
        }

        internal void Report() => _log.Report();

        private void CountUnlessAnnounced(BinaryEmulator Instance, long Epoch, long LateMs, string Name)
        {
            if (!SpinWait.SpinUntil(() => Instance.WakeSignal.Current != Epoch, AnnounceMs))
                Count(Name, LateMs);
        }

        private void Count(string Name, long LateMs)
        {
            lock (_gaps)
            {
                (long Known, long Longest) = _gaps.GetValueOrDefault(Name);
                _gaps[Name] = (Known + 1, Math.Max(Longest, LateMs));
            }

            _log.Report();
        }

        private void Describe(StringBuilder Text)
        {
            Text.Append(CultureInfo.InvariantCulture, $" {_sleeps} sleeps, {_silentSleeps} without a bump");
            lock (_gaps)
            {
                foreach ((string Name, (long Known, long Longest)) in _gaps)
                    Text.Append(CultureInfo.InvariantCulture, $", GAP {Name} {Known} longest {Longest} ms");
            }
        }
    }
}
