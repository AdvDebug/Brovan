using System;
using System.Diagnostics;
using System.Threading;

namespace Brovan.Core.Emulation
{
    internal static class HostWorkDelay
    {
        internal const int Due = 0;

        // The pass does not run PollHostWork for it.
        internal const int Tick = 5;

        internal const int Quiet = int.MaxValue;

        private static readonly long _ticksPerMillisecond = Stopwatch.Frequency / 1000;

        // Environment.TickCount64 moves in steps of up to 16 ms on a Windows host.
        internal static long FineClock => Stopwatch.GetTimestamp() / _ticksPerMillisecond;

        internal static int Until(long DueAt, long Now) => DueAt <= Now ? Due : (int)Math.Min(DueAt - Now, Quiet);
    }

    internal sealed class AnnouncedWork
    {
        internal const int RetryMilliseconds = 50;

        private readonly string _name;
        private long _triedEpoch = -1;
        private long _retryAt;
        private long _hostEpoch;
        private bool _isRetry;

        internal AnnouncedWork(string Name) => _name = Name;

        internal int DelayMs(WakeSignal Wake) => Wake.Current != Volatile.Read(ref _triedEpoch) ? HostWorkDelay.Due : RetryInMs;

        internal int RetryInMs => HostWorkDelay.Until(Volatile.Read(ref _retryAt), HostWorkDelay.FineClock);

        // Before the try, so a bump during it makes the work due again.
        internal void BeginTry(WakeSignal Wake)
        {
            long Epoch = Wake.Current;
            _isRetry = Epoch == _triedEpoch && RetryInMs == HostWorkDelay.Due;
            _hostEpoch = Wake.HostCurrent;
            Volatile.Write(ref _retryAt, HostWorkDelay.FineClock + RetryMilliseconds);
            Volatile.Write(ref _triedEpoch, Epoch);
        }

        internal void EndTry(BinaryEmulator Instance)
        {
            if (_isRetry && Instance.WakeSignal.Current != _triedEpoch)
                Instance.IdleGaps?.RetryFoundWork(Instance, _hostEpoch, _name);
        }

        internal void TryAgain() => Volatile.Write(ref _triedEpoch, -1);
    }
}
