using System;

namespace Brovan.Core.Emulation
{
    // The standard and the compacted layout agree up to the end of the AVX component.
    internal static unsafe class XsaveImage
    {
        public const ulong X87 = 1UL << 0;
        public const ulong Sse = 1UL << 1;
        public const ulong Avx = 1UL << 2;
        public const ulong Components = X87 | Sse | Avx;
        public const ulong Compacted = 1UL << 63;

        public const ulong InitialControl = 0x37F;
        public const ulong InitialMxcsr = 0x1F80;

        public const int ControlOffset = 0;
        public const int StatusOffset = 2;
        public const int MxcsrOffset = 24;
        public const int XmmOffset = 160;
        public const int HeaderOffset = 512;
        public const int CompactionOffset = 520;
        public const int YmmHighOffset = 576;
        public const int VectorRegisters = 16;
        public const int Size = YmmHighOffset + VectorRegisters * 16;

        public const int X87Values = X87Registers * 2;

        private const int X87Registers = 8;
        private const int TagOffset = 4;
        private const int X87Offset = 32;
        private const int X87Stride = 16;
        private const ulong EmptyTags = 0xFFFF;

        // Registers R0 to R7 as 16 values, significand first. The image holds them from ST0 on, and its tag byte has one
        // bit for each of R0 to R7.
        public static void ReadX87(byte* image, ulong[] registers, out ulong statusWord, out ulong tagWord)
        {
            statusWord = 0;
            tagWord = EmptyTags;
            Array.Clear(registers, 0, X87Values);
            if ((*(ulong*)(image + HeaderOffset) & X87) == 0)
                return;

            statusWord = *(ushort*)(image + StatusOffset);
            tagWord = FullTags(image[TagOffset]);
            for (int i = 0; i < X87Registers; i++)
            {
                byte* slot = image + X87Offset + i * X87Stride;
                int register = PhysicalRegister(statusWord, i);
                registers[register * 2] = *(ulong*)slot;
                registers[register * 2 + 1] = *(ushort*)(slot + 8);
            }
        }

        public static void WriteX87(byte* image, ulong[] registers, ulong statusWord, ulong tagWord)
        {
            *(ushort*)(image + StatusOffset) = (ushort)statusWord;
            image[TagOffset] = ShortTags(tagWord);
            for (int i = 0; i < X87Registers; i++)
            {
                byte* slot = image + X87Offset + i * X87Stride;
                int register = PhysicalRegister(statusWord, i);
                *(ulong*)slot = registers[register * 2];
                *(ulong*)(slot + 8) = (ushort)registers[register * 2 + 1];
            }

            *(ulong*)(image + HeaderOffset) |= X87;
        }

        private static int PhysicalRegister(ulong statusWord, int stackIndex) => ((int)(statusWord >> 11) + stackIndex) & 7;

        public static ulong FullTags(byte shortTags)
        {
            ulong tags = 0;
            for (int i = 0; i < X87Registers; i++)
            {
                if ((shortTags & (1 << i)) == 0)
                    tags |= 3UL << (i * 2);
            }

            return tags;
        }

        public static byte ShortTags(ulong tagWord)
        {
            int tags = 0;
            for (int i = 0; i < X87Registers; i++)
            {
                if ((tagWord >> (i * 2) & 3) != 3)
                    tags |= 1 << i;
            }

            return (byte)tags;
        }
    }
}
