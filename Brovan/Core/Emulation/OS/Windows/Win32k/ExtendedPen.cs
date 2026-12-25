using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT counts the dashes of a line of one pixel along its longer axis.
    internal sealed class ThinDashes
    {
        private const int Unit = 3;

        // For the styles 1 to 4.
        private static readonly ThinDashes[] Styles = { new([6, 2], Unit), new([1, 1], Unit), new([3, 2, 1, 2], Unit), new([3, 1, 1, 1, 1, 1], Unit) };
        private static readonly ThinDashes Alternate = new([1, 1], 1);

        private readonly int[] Ends;

        internal int Length => Ends[^1];

        private ThinDashes(uint[] Entries, int Unit)
        {
            // An odd count swaps the dashes and the gaps each time.
            Ends = new int[(Entries.Length & 1) == 0 ? Entries.Length : 2 * Entries.Length];
            int End = 0;
            for (int i = 0; i < Ends.Length; i++)
                Ends[i] = End += (int)Entries[i % Entries.Length] * Unit;
        }

        internal static ThinDashes Of(uint Style, uint[] Entries)
        {
            if (Style is >= Win32kHelper.PenStyleDash and <= Win32kHelper.PenStyleDashDotDot)
                return Styles[Style - Win32kHelper.PenStyleDash];
            if (Style == Win32kHelper.PenStyleAlternate)
                return Alternate;

            return Style == Win32kHelper.PenStyleUser ? new ThinDashes(Entries, Unit) : null;
        }

        // From and To are the ends of the dash or gap around a position.
        internal bool IsDash(int Position, out int From, out int To)
        {
            int Index = 0;
            while (Position >= Ends[Index])
                Index++;

            From = Index == 0 ? 0 : Ends[Index - 1];
            To = Ends[Index];
            return (Index & 1) == 0;
        }
    }

    internal sealed class ExtendedPen
    {
        internal bool IsGeometric { get; init; }
        internal uint BrushStyle { get; init; }
        internal ulong ClientHatch { get; init; }
        internal uint[] Entries { get; init; }
        internal PenEnd End { get; init; }
        internal PenJoin Join { get; init; }

        // Only a cosmetic pen has the first, and only a geometric pen the second, in logical units.
        internal ThinDashes ThinDashes { get; init; }
        internal float[] WideDashes { get; init; }
    }

    internal static partial class Win32kHelper
    {
        internal const uint PenStyleSolid = 0;
        internal const uint PenStyleDash = 1;
        internal const uint PenStyleDashDotDot = 4;
        internal const uint PenStyleUser = 7;
        internal const uint PenStyleAlternate = 8;
        internal const uint PenStyleMask = 0xF;
        internal const int MaxPenEntries = 16;

        private const uint PenTypeMask = 0xF0000;
        private const uint PenGeometric = 0x10000;
        private const uint PenEndMask = 0xF00;
        private const uint PenJoinMask = 0xF000;
        private const int PenEndShift = 8;
        private const int PenJoinShift = 12;
        private const uint MaxCosmeticEntry = 0x3FFF;
        private const byte ExtendedPenHandleType = 0x50;
        private const uint BrushStylePackedDib = 6;

        // For the styles 1 to 4, in widths of the pen.
        private static readonly uint[][] WideDashes = { [3, 1], [1, 1], [3, 1, 1, 1], [3, 1, 1, 1, 1, 1] };

        // NT: GreExtCreatePen. Hatch is the hatch style, the bitmap or the packed DIB.
        internal static ulong CreateExtendedPen(BinaryEmulator Instance, uint Style, int Width, uint BrushStyle, uint ColorRef, ulong ClientHatch, ulong Hatch, uint[] Entries,
            uint DibBytes)
        {
            uint Dash = Style & PenStyleMask;
            if (Dash == PenStyleNull)
                return GetState(Instance).StockObjects[NullPenIndex];

            bool IsGeometric = (Style & PenTypeMask) == PenGeometric;
            uint End = (Style & PenEndMask) >> PenEndShift;
            uint Join = (Style & PenJoinMask) >> PenJoinShift;
            bool IsUser = Dash == PenStyleUser;
            bool Fits = (Style & ~(PenTypeMask | PenJoinMask | PenEndMask | PenStyleMask)) == 0 && ((Style & PenTypeMask) == 0 || IsGeometric)
                && End <= (uint)PenEnd.Flat && Join <= (uint)PenJoin.Miter && Dash <= PenStyleAlternate && Dash != (IsGeometric ? PenStyleAlternate : PenStyleInsideFrame)
                && Width != int.MinValue && Entries != null && IsUser == (Entries.Length != 0) && Entries.Length <= MaxPenEntries;
            float[] Dashes = null;
            if (Fits)
            {
                Width = Math.Abs(Width);
                if (!IsGeometric)
                    Fits = Width == 1 && (BrushStyle == 0 || (BrushStyle == BrushStyleHatched && Hatch is FirstTextHatch or FirstGroundHatch)) && AreThinEntries(Entries);
                else if (Dash != PenStyleSolid && Dash != PenStyleInsideFrame)
                    Fits = IsUser ? TryMakeDashes(Entries, 1, false, out Dashes) : TryMakeDashes(WideDashes[Dash - PenStyleDash], Width, End != (uint)PenEnd.Flat, out Dashes);
            }

            if (!Fits)
            {
                SetLastGdiError(Instance, ERROR_INVALID_PARAMETER);
                return 0;
            }

            Win32kPenBrush Ink = default;
            switch (BrushStyle)
            {
                case 0:
                    break;

                case BrushStyleNull:
                    return GetState(Instance).StockObjects[NullPenIndex];

                case BrushStyleHatched:
                    if (!TryMakeHatch((uint)Hatch, ColorRef, out Ink))
                        return 0;
                    break;

                case BrushStylePattern:
                    if (!TryMakePattern(Instance, Hatch, out Ink))
                        return 0;
                    break;

                case BrushStylePackedDib:
                    if (!NtGdiCreateDIBBrush.TryMakePattern(Instance, Hatch, ColorRef, DibBytes, 0, out Ink))
                        return 0;
                    break;

                default:
                    SetLastGdiError(Instance, ERROR_INVALID_PARAMETER);
                    return 0;
            }

            return CreatePenBrush(Instance, new Win32kPenBrush
            {
                IsPen = true,
                Style = Style,
                ColorRef = ColorRef,
                PenWidth = Width,
                Pattern = Ink.Pattern,
                Hatch = Ink.Hatch,
                Extended = new ExtendedPen
                {
                    IsGeometric = IsGeometric,
                    BrushStyle = BrushStyle,
                    ClientHatch = ClientHatch,
                    Entries = Entries,
                    End = (PenEnd)End,
                    Join = (PenJoin)Join,
                    ThinDashes = IsGeometric ? null : ThinDashes.Of(Dash, Entries),
                    WideDashes = Dashes,
                },
            });
        }

        private static bool AreThinEntries(uint[] Entries)
        {
            uint Sum = 0;
            foreach (uint Entry in Entries)
            {
                if (Entry is 0 or > MaxCosmeticEntry)
                    return false;

                Sum += Entry;
            }

            return Sum <= MaxCosmeticEntry;
        }

        // NT makes room for round and square ends, so a dash is one width shorter and a gap one width longer.
        private static bool TryMakeDashes(uint[] Entries, int Width, bool HasEnds, out float[] Dashes)
        {
            Dashes = new float[Entries.Length];
            long Sum = 0;
            for (int i = 0; i < Entries.Length; i++)
            {
                long Length = unchecked((int)Entries[i]);
                if (HasEnds)
                    Length += (i & 1) == 0 ? -1 : 1;
                Length *= Width;
                if (Length < 0)
                    return false;

                Sum += Length;
                Dashes[i] = Length;
            }

            return Sum is > 0 and <= int.MaxValue;
        }
    }
}
