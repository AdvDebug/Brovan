using System;
using System.Runtime.InteropServices;

namespace Brovan.Core.Emulation
{
    // Mirrors Brovan/native/fex/brovfex.h.
    internal static class FexNative
    {
        private const string Library = "libbrovanfex.so";

        public const uint AbiVersion = 7;

        public const int Ok = 0;
        public const int Failed = 1;
        public const int Invalid = 2;

        public const uint ConfigTso = 0x1;
        public const uint ConfigX87Reduced = 0x2;

        public const uint ExitNone = 0;
        public const uint ExitSyscall = 1;
        public const uint ExitException = 2;
        public const uint ExitInterrupt = 3;
        public const uint ExitAccess = 4;
        public const uint ExitStopped = 5;

        public const uint AccessRead = 0;
        public const uint AccessWrite = 1;

        public const uint ExitMayHitBlock = 1;

        public const int SmcNone = 0;
        public const int SmcCleared = 1;
        public const int SmcAlready = 2;
        public const int SmcFailed = 3;

        public const int OrderedHeld = 0;
        public const int OrderedUnmapped = 1;
        public const int OrderedWritable = 2;
        public const int OrderedWritten = 3;
        public const int OrderedCount = 4;

        public enum Register : uint
        {
            Rax = 0, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi,
            R8, R9, R10, R11, R12, R13, R14, R15,
            Rip, Rflags, FsBase, GsBase,
            Cs, Ds, Es, Fs, Gs, Ss,
            Mxcsr, Fpcw, Fpsw, Fptag,
            Dr0, Dr1, Dr2, Dr3, Dr7,
            Count
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct Config
        {
            public uint Size;
            public uint Flags;
            public ulong WindowBase;
            public uint AddressBits;
            public uint ProcessorId;
            public ulong GuestTscHz;
            public uint GuestBits;
            public uint OrderedLimit;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct CpuidLeaf
        {
            public uint Leaf;
            public uint Subleaf;
            public uint UsesSubleaf;
            public uint Eax, Ebx, Ecx, Edx;
            public uint Reserved;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct Exit
        {
            public uint Kind;
            public uint Vector;
            public ulong ErrorCode;
            public ulong Rip;
            public ulong NextRip;
            public ulong Address;
            public uint Access;
            public uint Flags;
        }

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern uint brov_fex_abi_version();

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr brov_fex_context_create(in Config config, byte[] error, uint errorSize);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern void brov_fex_context_destroy(IntPtr context);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_set_cpuid(IntPtr context, CpuidLeaf[] leaves, uint count);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_set_interrupt_gates(IntPtr context, ulong[] gates);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_set_cycle_counter(IntPtr context, long hostStart, long hostFrequency, long qpcFrequency,
            ulong tscPerQpc, long skewCounts);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_set_executable(IntPtr context, ulong guest, ulong size, int executable);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_invalidate(IntPtr context, ulong guest, ulong size);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern unsafe int brov_fex_set_ordered_places(IntPtr context, ulong image, OrderedRange* ranges, uint rangeCount,
            uint* places, uint placeCount);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_drop_ordered_places(IntPtr context, ulong guest, ulong size);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern unsafe int brov_fex_ordered_counts(IntPtr context, ulong* counts);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_smc(IntPtr context, ulong guest);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_host_written(IntPtr context, ulong guest, ulong size, out uint changed);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr brov_fex_processor_create(IntPtr context);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern void brov_fex_processor_destroy(IntPtr processor);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern unsafe int brov_fex_read_registers(IntPtr processor, uint* ids, ulong* values, uint count);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern unsafe int brov_fex_gp_state(IntPtr processor, ulong** gregs, ulong** rip);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern unsafe int brov_fex_write_registers(IntPtr processor, uint* ids, ulong* values, uint count);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_read_xmm(IntPtr processor, ulong[] values);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_write_xmm(IntPtr processor, ulong[] values);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_read_x87(IntPtr processor, ulong[] values);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_write_x87(IntPtr processor, ulong[] values);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_run(IntPtr processor, out Exit exit);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int brov_fex_stop(IntPtr processor);
    }
}
