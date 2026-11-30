using System.Text;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation
{
    // A count that is odd while a writer edits what it guards. Readers read with no lock and read again when the count
    // moved. One writer at a time opens it, under the lock that guards the edits. A struct, so it stays inside its
    // owner. Never copy it.
    internal struct ReadSequence
    {
        private long _value;
        private int _depth;
        private int _writer;
        private readonly ReadSequenceStats _stats;

        internal ReadSequence(ReadSequenceStats Stats) => _stats = Stats;

        internal readonly bool IsOpen => _depth != 0;

        internal void Open()
        {
            if (_depth++ != 0)
                return;

            _writer = Environment.CurrentManagedThreadId;
            Interlocked.Increment(ref _value);
        }

        internal void Close()
        {
            if (--_depth != 0)
                return;

            _writer = 0;
            Volatile.Write(ref _value, _value + 1);
        }

        // The writer reads inside its own window and gets the odd count.
        internal long BeginRead()
        {
            long Sequence = Volatile.Read(ref _value);
            if ((Sequence & 1) == 0 || _writer == Environment.CurrentManagedThreadId)
                return Sequence;

            _stats.Count(ReadSequenceStats.Waited);
            SpinWait Spin = default;
            while (((Sequence = Volatile.Read(ref _value)) & 1) != 0)
                Spin.SpinOnce();
            return Sequence;
        }

        internal bool EndRead(long Sequence)
        {
            Volatile.ReadBarrier();
            if (Volatile.Read(ref _value) == Sequence)
                return true;

            _stats.Count(ReadSequenceStats.Retried);
            return false;
        }
    }

    // Only the slow paths count: a read that met an open window, and one that read again.
    internal sealed class ReadSequenceStats
    {
        internal const int Waited = 0;
        internal const int Retried = 1;
        private const int Ticks = 2;

        private static ReadSequenceStats[] _all = Array.Empty<ReadSequenceStats>();
        private static readonly object _allSync = new();

        private readonly PeriodicStats _stats;
        private readonly StatsSlots _slots = new(Ticks + 1);

        internal ReadSequenceStats(string Variable, string Title)
        {
            _stats = new PeriodicStats(Variable, Title, Describe);
            lock (_allSync)
                Volatile.Write(ref _all, [.. _all, this]);
        }

        internal void Count(int Index)
        {
            if (!_stats.Enabled)
                return;

            long[] S = _slots.Current.Values;
            S[Index]++;
            _stats.TickSlot(ref S[Ticks]);
        }

        private void Describe(StringBuilder Text) =>
            Text.Append(" waited=").Append(_slots.Sum(Waited)).Append(" retried=").Append(_slots.Sum(Retried));

        internal static void ReportAll()
        {
            foreach (ReadSequenceStats Stats in Volatile.Read(ref _all))
            {
                if (Stats._stats.Enabled)
                    Stats._stats.Report();
            }
        }
    }
}
