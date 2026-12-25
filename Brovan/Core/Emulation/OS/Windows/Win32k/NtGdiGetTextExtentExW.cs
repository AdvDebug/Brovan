using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetTextExtentExW : IWinSyscall
    {
        private const uint MaxCharacters = 0x682AAA;
        private const uint GlyphIndices = 1;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            ulong TextPtr = Instance.WinHelper.GetArg(1);
            uint Count = (uint)Instance.WinHelper.GetArg(2);
            uint MaxExtent = (uint)Instance.WinHelper.GetArg(3);
            ulong FitPtr = Instance.WinHelper.GetArg(4);
            ulong ExtentsPtr = Instance.WinHelper.GetArg(5);
            ulong SizePtr = Instance.WinHelper.GetArg(6);
            uint Flags = (uint)Instance.WinHelper.GetArg(7);

            bool Measured = SizePtr != 0 && (Count == 0 || (Count <= MaxCharacters && TextPtr != 0
                && Measure(Instance, Hdc, TextPtr, (int)Count, FitPtr != 0 ? MaxExtent : uint.MaxValue, FitPtr, ExtentsPtr, SizePtr, Flags)));

            // NT: no text is no size and no fit, also for a bad DC.
            if (Measured && Count == 0)
                Measured = WriteResult(Instance, SizePtr, 0, 0, FitPtr, 0);

            Instance.SetBooleanSyscallReturn(Measured);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static bool Measure(BinaryEmulator Instance, ulong Hdc, ulong TextPtr, int Count, uint MaxExtent, ulong FitPtr, ulong ExtentsPtr,
            ulong SizePtr, uint Flags)
        {
            if (!Win32kHelper.IsKnownDc(Instance, Hdc))
            {
                Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);
                return false;
            }

            if (!Win32kHelper.TryGetWidthSource(Instance, Hdc, out ITextMetricsSupport Source, out IntPtr Font))
                return false;

            CharWidthFlags WidthFlags = CharWidthFlags.Integer | ((Flags & GlyphIndices) != 0 ? CharWidthFlags.GlyphIndices : 0);
            int ChunkCharacters = NtReadFile.IoChunkBytes / (sizeof(ushort) + sizeof(uint));
            long Extent = 0;
            uint Fit = 0;
            bool Fits = true;
            for (int Done = 0; Done < Count;)
            {
                int Characters = Math.Min(Count - Done, ChunkCharacters);
                Span<byte> Scratch = Instance.WinHelper.Shared.GetSpan((ulong)Characters * 6).Slice(0, Characters * 6);
                Span<uint> Widths = MemoryMarshal.Cast<byte, uint>(Scratch.Slice(0, Characters * sizeof(uint)));
                Span<byte> Codes = Scratch.Slice(Characters * sizeof(uint));
                if (!Instance.ReadMemory(TextPtr + (ulong)Done * sizeof(ushort), Codes)
                    || !Win32kHelper.TryGetCharWidths(Instance, Source, Font, false, 0, MemoryMarshal.Cast<byte, ushort>(Codes), (uint)WidthFlags, Widths))
                    return false;

                uint First = Fit;
                for (int Index = 0; Index < Characters; Index++)
                {
                    Extent += (int)Widths[Index];
                    Fits = Fits && Extent <= MaxExtent;
                    if (Fits)
                    {
                        Widths[Index] = (uint)Extent;
                        Fit++;
                    }
                }

                Span<byte> Fitting = Scratch.Slice(0, (int)(Fit - First) * sizeof(uint));
                if (ExtentsPtr != 0 && !Fitting.IsEmpty && !Instance.WriteMemory(ExtentsPtr + (ulong)First * sizeof(uint), Fitting))
                    return false;

                Done += Characters;
            }

            return Instance.WinHelper.GetTextMetrics(Font, out TextMetricsData Metrics)
                && WriteResult(Instance, SizePtr, (int)Math.Min(Extent, int.MaxValue), Metrics.Height, FitPtr, Fit);
        }

        private static bool WriteResult(BinaryEmulator Instance, ulong SizePtr, int Width, int Height, ulong FitPtr, uint Fit)
        {
            Span<byte> Size = stackalloc byte[8];
            BinaryPrimitives.WriteInt32LittleEndian(Size, Width);
            BinaryPrimitives.WriteInt32LittleEndian(Size.Slice(4), Height);
            return Instance.WriteMemory(SizePtr, Size) && (FitPtr == 0 || Instance._emulator.WriteMemory(FitPtr, Fit, 4));
        }
    }
}
