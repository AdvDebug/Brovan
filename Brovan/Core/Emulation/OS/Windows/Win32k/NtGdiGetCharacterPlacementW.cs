using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetCharacterPlacementW : IWinSyscall
    {
        private const uint UseKerning = 0x8;
        private const uint Justify = 0x10000;
        private const uint LimitExtent = 0x100000;
        private const uint JustifyAtMarks = 0x200000;
        private const int MaxCharacters = 0x9C4000;
        private const long MaxWorkBytes = 40960000;

        // GCP_RESULTSW
        private const int PointerFields = 6;
        private const int OutTextField = 0;
        private const int OrderField = 1;
        private const int WidthsField = 2;
        private const int CaretsField = 3;
        private const int ClassField = 4;
        private const int GlyphsField = 5;

        private static ReadOnlySpan<byte> FieldBytes => [sizeof(char), sizeof(uint), sizeof(int), sizeof(int), sizeof(byte), sizeof(ushort)];

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            ulong TextPtr = Instance.WinHelper.GetArg(1);
            int Count = (int)Instance.WinHelper.GetArg(2);
            int MaxExtent = (int)Instance.WinHelper.GetArg(3);
            ulong ResultsPtr = Instance.WinHelper.GetArg(4);
            uint Flags = (uint)Instance.WinHelper.GetArg(5);

            Instance.SetRawSyscallReturn(Count < 0 || MaxExtent < -1 || TextPtr == 0 ? 0 : Place(Instance, Hdc, TextPtr, Count, (uint)MaxExtent, ResultsPtr, Flags));
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static uint Place(BinaryEmulator Instance, ulong Hdc, ulong TextPtr, int Count, uint MaxExtent, ulong ResultsPtr, uint Flags)
        {
            int PointerSize = Instance.WinHelper.PointerSize;
            Span<ulong> Outputs = stackalloc ulong[PointerFields];
            Outputs.Clear();
            int CountsOffset = (1 + PointerFields) * PointerSize;
            if (ResultsPtr != 0)
            {
                Span<byte> Results = stackalloc byte[8 * sizeof(ulong)];
                Results = Results.Slice(0, CountsOffset + 2 * sizeof(uint));
                if ((ResultsPtr & 3) != 0 || !Instance.IsAccessible(ResultsPtr, (ulong)Results.Length, true) || !Instance.ReadMemory(ResultsPtr, Results))
                    return 0;

                for (int Field = 0; Field < PointerFields; Field++)
                    Outputs[Field] = WinSysHelper.ReadPointerField(Results, Field + 1, (uint)PointerSize);
                Count = Math.Min(Count, BinaryPrimitives.ReadInt32LittleEndian(Results.Slice(CountsOffset)));
            }

            // NT: the text and the results together get one buffer of this size at most.
            long WorkBytes = Count * (long)sizeof(char);
            for (int Field = 0; Field < PointerFields; Field++)
                WorkBytes += Outputs[Field] != 0 ? (long)Count * FieldBytes[Field] : 0;
            if (Count <= 0 || Count > MaxCharacters || WorkBytes > MaxWorkBytes)
                return 0;

            using CallBuffer Text = new CallBuffer(Count * sizeof(char));
            using CallBuffer Widths = new CallBuffer(Count * sizeof(int));
            Span<char> Characters = MemoryMarshal.Cast<byte, char>(Text.Span);
            Span<int> Advances = MemoryMarshal.Cast<byte, int>(Widths.Span);
            if (!Instance.ReadMemory(TextPtr, Text.Span))
                return 0;

            List<int> Marks = null;
            if ((Flags & JustifyAtMarks) != 0 && Outputs[WidthsField] != 0)
            {
                if (!Instance.ReadMemory(Outputs[WidthsField], Widths.Span))
                    return 0;
                Marks = FindAll<int>(Advances, 1);
            }

            if (!TryMeasure(Instance, Hdc, Characters, Advances, out int Extent, out int Height))
                return 0;

            if (ResultsPtr == 0)
                return PackSize(Extent, Height);

            bool Limits = (Flags & (LimitExtent | Justify)) != 0;
            bool Spaces = Outputs[WidthsField] != 0 || Outputs[CaretsField] != 0;
            int Fit = Limits ? CountFitting(Advances, MaxExtent) : Count;
            if (Fit == 0)
                return Instance._emulator.WriteMemory(ResultsPtr + (ulong)CountsOffset, (ulong)(uint)Count, 8) ? PackSize(Extent, Height) : 0;

            if ((Flags & UseKerning) != 0 && Spaces && Fit >= 2)
                Kern(Instance, Hdc, Characters.Slice(0, Fit), Advances, ref Extent, Limits ? MaxExtent : null, ref Fit);
            if (Fit == 0 || ((Flags & Justify) != 0 && Spaces && !TryJustify(Characters, Advances, Marks, MaxExtent, ref Extent, ref Fit)))
                return 0;

            if (Outputs[GlyphsField] != 0
                && Win32kHelper.GetGlyphIndices(Instance, Hdc, TextPtr, Fit, Outputs[GlyphsField], 0, false) == Win32kHelper.GdiError)
                return 0;

            return WriteResults(Instance, Outputs, ResultsPtr + (ulong)CountsOffset, Characters.Slice(0, Fit), Advances.Slice(0, Fit)) ? PackSize(Extent, Height) : 0;
        }

        private static uint PackSize(int Extent, int Height) => (ushort)Extent | ((uint)Height << 16);

        private static bool TryMeasure(BinaryEmulator Instance, ulong Hdc, ReadOnlySpan<char> Text, Span<int> Advances, out int Extent, out int Height)
        {
            Extent = 0;
            Height = 0;
            if (!Win32kHelper.IsKnownDc(Instance, Hdc) || !Win32kHelper.TryGetWidthSource(Instance, Hdc, out ITextMetricsSupport Source, out IntPtr Font)
                || !Win32kHelper.TryGetCharWidths(Instance, Source, Font, false, 0, MemoryMarshal.Cast<char, ushort>(Text), (uint)CharWidthFlags.Integer,
                    MemoryMarshal.Cast<int, uint>(Advances))
                || !Instance.WinHelper.GetTextMetrics(Font, out TextMetricsData Metrics))
                return false;

            Height = Metrics.Height;
            foreach (int Advance in Advances)
                Extent += Advance;
            return true;
        }

        private static int CountFitting(ReadOnlySpan<int> Advances, uint MaxExtent)
        {
            long Reached = 0;
            for (int Index = 0; Index < Advances.Length; Index++)
            {
                Reached += Advances[Index];
                if (Reached > MaxExtent)
                    return Index;
            }

            return Advances.Length;
        }

        private static void Kern(BinaryEmulator Instance, ulong Hdc, ReadOnlySpan<char> Text, Span<int> Advances, ref int Extent, uint? MaxExtent, ref int Fit)
        {
            KerningPairData[] Pairs = NtGdiGetKerningPairs.ReadAll(Instance, Hdc);
            if (Pairs.Length == 0)
                return;

            Dictionary<(ushort, ushort), int> Amounts = new Dictionary<(ushort, ushort), int>(Pairs.Length);
            foreach (KerningPairData Pair in Pairs)
            {
                Amounts.TryGetValue((Pair.First, Pair.Second), out int Before);
                Amounts[(Pair.First, Pair.Second)] = Before + Pair.Amount;
            }

            for (int Index = 0; Index + 1 < Text.Length; Index++)
            {
                if (!Amounts.TryGetValue((Text[Index], Text[Index + 1]), out int Amount))
                    continue;

                Advances[Index] += Amount;
                Extent += Amount;
            }

            // NT: only a limit cuts the text, and it compares the width without a sign.
            while (MaxExtent is uint Most && (uint)Extent > Most && Fit > 0)
                Extent -= Advances[--Fit];
        }

        // NT: the spaces at the end go, and what is left of the extent goes to the marks, the spaces or every character.
        private static bool TryJustify(ReadOnlySpan<char> Text, Span<int> Advances, List<int> Marks, uint MaxExtent, ref int Extent, ref int Fit)
        {
            while (Fit > 0 && Text[Fit - 1] == ' ')
                Extent -= Advances[--Fit];
            if (Fit == 0)
                return false;

            int Slack = unchecked((int)(MaxExtent - (uint)Extent));
            if (Slack >= 0 && Fit >= 2)
            {
                if (Marks == null || Marks.Count == 0)
                    Marks = FindAll(Text.Slice(0, Fit), ' ');

                int Places = Marks.Count;
                while (Places > 0 && Marks[Places - 1] >= Fit)
                    Places--;
                int Parts = Places != 0 ? Places : Fit - 1;
                (int Each, int More) = Math.DivRem(Slack, Parts);
                for (int Index = 0; Index < Parts; Index++)
                    Advances[Places != 0 ? Marks[Index] : Index] += Each + (Index < More ? 1 : 0);
            }

            Extent = (int)MaxExtent;
            return true;
        }

        private static List<int> FindAll<T>(ReadOnlySpan<T> Values, T Wanted) where T : IEquatable<T>
        {
            List<int> Found = new List<int>();
            for (int Index = 0; Index < Values.Length; Index++)
            {
                if (Values[Index].Equals(Wanted))
                    Found.Add(Index);
            }

            return Found;
        }

        private static bool WriteResults(BinaryEmulator Instance, ReadOnlySpan<ulong> Outputs, ulong CountsPtr, ReadOnlySpan<char> Text, Span<int> Advances)
        {
            int Fit = Text.Length;
            Span<int> Counts = stackalloc int[] { Fit, Fit };
            if (!Instance.WriteMemory(CountsPtr, MemoryMarshal.AsBytes(Counts)))
                return false;

            if ((Outputs[OutTextField] != 0 && !Instance.WriteMemory(Outputs[OutTextField], MemoryMarshal.AsBytes(Text)))
                || (Outputs[WidthsField] != 0 && !Instance.WriteMemory(Outputs[WidthsField], MemoryMarshal.AsBytes(Advances))))
                return false;

            if (Outputs[CaretsField] != 0)
            {
                int Reached = 0;
                foreach (ref int Advance in Advances)
                    (Advance, Reached) = (Reached, Reached + Advance);
                if (!Instance.WriteMemory(Outputs[CaretsField], MemoryMarshal.AsBytes(Advances)))
                    return false;
            }

            if (Outputs[OrderField] != 0)
            {
                for (int Index = 0; Index < Fit; Index++)
                    Advances[Index] = Index;
                if (!Instance.WriteMemory(Outputs[OrderField], MemoryMarshal.AsBytes(Advances)))
                    return false;
            }

            if (Outputs[ClassField] == 0)
                return true;

            Span<byte> Classes = MemoryMarshal.AsBytes(Advances).Slice(0, Fit);
            Classes.Fill(1);
            return Instance.WriteMemory(Outputs[ClassField], Classes);
        }
    }
}
