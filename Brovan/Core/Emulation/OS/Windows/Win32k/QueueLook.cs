using System.Numerics;
using static Brovan.Core.Emulation.OS.Windows.Win32k.Win32kHelper;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: fsChangeBits. A thread that looks at its queue clears the bits it asks for, and what comes later sets them again.
    internal sealed class QueueLook
    {
        // NT: a wait keeps its flags above the mask (xxxGetInputEvent), and MWMO_INPUTAVAILABLE counts what a look has seen.
        internal const uint CountsSeen = 0x4 << 16;

        private readonly ulong[] SeenUpTo = new ulong[16];
        private long SeenPaints;
        private bool SawPaint;
        private bool SawSent;

        // A timer that was due then is not new.
        internal long TimerTime { get; private set; } = long.MinValue;

        internal void Note(uint Asked, ulong LastArrival, long Now, bool HasPaint, long Paints, bool HasSent)
        {
            for (uint Left = (ushort)Asked; Left != 0; Left &= Left - 1)
                SeenUpTo[BitOperations.TrailingZeroCount(Left)] = LastArrival;

            if ((Asked & QS_TIMER) != 0)
                TimerTime = Now;

            if ((Asked & QS_PAINT) != 0)
                (SawPaint, SeenPaints) = (HasPaint, Paints);

            if ((Asked & QS_SENDMESSAGE) != 0)
                SawSent = HasSent;
        }

        internal uint NewOf(uint Bits, ulong Arrival)
        {
            uint New = 0;
            for (uint Left = (ushort)Bits; Left != 0; Left &= Left - 1)
            {
                if (Arrival > SeenUpTo[BitOperations.TrailingZeroCount(Left)])
                    New |= Left & (0 - Left);
            }

            return New;
        }

        // A window can also become paintable without a change of its own, when a parent is shown or a lock ends.
        internal bool IsPaintNew(long Paints) => !SawPaint || Paints != SeenPaints;

        internal bool IsSentNew(ulong LastSent) => !SawSent || NewOf(QS_SENDMESSAGE, LastSent) != 0;

        // NT: CalcWakeMask. A read clears no kind that its filter cannot match, and leaves the sent messages to their receiver.
        internal static uint AskedByRead(uint WakeMask, uint MinMessage, uint MaxMessage)
        {
            uint Asked = WakeMask & ~QS_SENDMESSAGE;
            if (MinMessage == 0 && MaxMessage == 0)
                return Asked;

            Asked &= ~QS_ALLPOSTMESSAGE;
            const uint NonClientMove = WM_MOUSEMOVE - NonClientMouseDelta;
            if (!Reaches(NonClientMove, NonClientMove) && !Reaches(WM_MOUSEMOVE, WM_MOUSEMOVE))
                Asked &= ~QS_MOUSEMOVE;
            if (!Reaches(NonClientMove + 1, NonClientMove + 9) && !Reaches(WM_LBUTTONDOWN, WM_MOUSEHWHEEL))
                Asked &= ~QS_MOUSEBUTTON;
            if (!Reaches(WM_KEYDOWN, WM_KEYDOWN + 9))
                Asked &= ~QS_KEY;
            if (!Reaches(WM_INPUT, WM_INPUT))
                Asked &= ~QS_RAWINPUT;
            if (!Reaches(WM_PAINT, WM_PAINT))
                Asked &= ~QS_PAINT;
            if (!Reaches(WM_TIMER, WM_TIMER) && !Reaches(WM_SYSTIMER, WM_SYSTIMER))
                Asked &= ~QS_TIMER;

            return Asked;

            bool Reaches(uint First, uint Last) => MinMessage <= Last && MaxMessage >= First;
        }
    }
}
