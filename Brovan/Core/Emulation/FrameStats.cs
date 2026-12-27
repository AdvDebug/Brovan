using System;
using System.Diagnostics;
using System.Numerics;
using System.Threading;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation
{
    public readonly struct FrameSummary
    {
        public readonly float FramesPerSecond;
        public readonly float FrameTimeMs;
        public readonly uint SlowGapUs;

        public FrameSummary(float FramesPerSecond, float FrameTimeMs, uint SlowGapUs)
        {
            this.FramesPerSecond = FramesPerSecond;
            this.FrameTimeMs = FrameTimeMs;
            this.SlowGapUs = SlowGapUs;
        }
    }

    public sealed class FrameStats
    {
        private const long WindowUs = 1_000_000;
        private const double SlowFactor = 1.5;

        private readonly uint[] GapsUs = new uint[BitOperations.RoundUpToPowerOf2((uint)Math.Max(MemoryBudget.FrameHistory, 2))];
        private long Presented;
        private long LastTicks;

        internal readonly HostFrameHint Hint = HostFrameHint.CreateForHost();

        public void NotePresent()
        {
            long Now = Stopwatch.GetTimestamp();
            long Previous = Interlocked.Exchange(ref LastTicks, Now);
            long Index = Interlocked.Increment(ref Presented);
            if (Previous != 0)
                GapsUs[Index & (GapsUs.Length - 1)] = ToMicroseconds(Now - Previous);

            Hint?.NoteFrame();
        }

        internal long MillisecondsSinceFrame
        {
            get
            {
                long Last = Volatile.Read(ref LastTicks);
                return Last == 0 ? long.MaxValue : (long)Stopwatch.GetElapsedTime(Last).TotalMilliseconds;
            }
        }

        // A present that lands during the read can leave a slot from the previous lap.
        public int Snapshot(Span<uint> Destination, out FrameSummary Summary)
        {
            long Count = Volatile.Read(ref Presented);
            long Last = Volatile.Read(ref LastTicks);
            long Available = Math.Min(Count - 1, GapsUs.Length);
            int Mask = GapsUs.Length - 1;

            long WindowFrames = 0;
            long WindowSum = Last == 0 ? WindowUs : ToMicroseconds(Stopwatch.GetTimestamp() - Last);
            long FrameSum = 0;
            for (long k = 0; k < Available && WindowSum < WindowUs; k++)
            {
                uint Gap = GapsUs[(Count - k) & Mask];
                WindowSum += Gap;
                FrameSum += Gap;
                WindowFrames++;
            }

            float Fps = WindowFrames == 0 ? 0 : (float)(WindowFrames * 1_000_000.0 / Math.Max(WindowSum, 1));
            float FrameMs = WindowFrames == 0 ? 0 : (float)(FrameSum / 1000.0 / WindowFrames);
            uint Slow = WindowFrames == 0 ? uint.MaxValue : (uint)Math.Min(FrameSum * SlowFactor / WindowFrames, uint.MaxValue);
            Summary = new FrameSummary(Fps, FrameMs, Slow);

            int Written = (int)Math.Clamp(Available, 0, Destination.Length);
            for (int k = 0; k < Written; k++)
                Destination[k] = GapsUs[(Count - Written + 1 + k) & Mask];

            return Written;
        }

        private static uint ToMicroseconds(long Ticks)
        {
            if (Ticks <= 0)
                return 0;

            return Ticks >= Stopwatch.Frequency * 4000 ? uint.MaxValue : (uint)(Ticks * 1_000_000 / Stopwatch.Frequency);
        }
    }
}
